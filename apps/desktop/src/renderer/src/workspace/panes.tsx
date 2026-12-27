import { Button } from '@constructive-io/ui/button';
import {
  createFloatingWindowStore,
  FloatingWindow,
  FloatingWindowTrigger,
  useWorkspaceFloatingPane
} from '@constructive-workspace/chrome/floating-window';
import type { PaneProps } from '@constructive-workspace/core';
import { useWorkspaceStore } from '@constructive-workspace/core/react';
import { Lock, ShieldCheck, Timer, Vault } from 'lucide-react';
import { useRef, useState } from 'react';

import { AccountsScreen } from '../screens/AccountsScreen';
import { TotpScreen } from '../screens/TotpScreen';
import { VaultScreen } from '../screens/VaultScreen';
import { VaultsScreen } from '../screens/VaultsScreen';
import { useDecryptionApp } from './context';
import { protectFloatingDialog } from './floating-dialog';

export const LoginsPane = ({ focused }: PaneProps) => <VaultItems focused={focused} loginsOnly />;
export const VaultPane = ({ focused }: PaneProps) => (
  <VaultItems focused={focused} loginsOnly={false} />
);

const VaultItems = ({ focused, loginsOnly }: { focused: boolean; loginsOnly: boolean }) => {
  const store = useWorkspaceStore();
  const {
    active,
    interactive,
    notifyVaultChanged,
    openItem,
    openItemRevision,
    vaultRevision,
    viewItem
  } = useDecryptionApp();
  const initialItemId =
    openItem && (openItem.kind === 'login') === loginsOnly ? openItem.id : undefined;
  return (
    <VaultScreen
      key={`${active}:${initialItemId ? openItemRevision : ''}`}
      focused={focused && interactive}
      vaultName={active}
      vaultRevision={vaultRevision}
      onVaultChanged={notifyVaultChanged}
      loginsOnly={loginsOnly}
      initialItemId={initialItemId}
      onOpenItem={viewItem}
      onViewCodes={() => store.run('decryption.openCodes')}
    />
  );
};

export const CodesPane = ({
  onNavigate,
  holdDialog
}: {
  onNavigate?: () => void;
  holdDialog?: () => () => void;
}) => {
  const store = useWorkspaceStore();
  const { active, notifyVaultChanged, vaultRevision, viewItem } = useDecryptionApp();
  return (
    <TotpScreen
      key={active}
      holdDialog={holdDialog}
      vaultRevision={vaultRevision}
      onVaultChanged={notifyVaultChanged}
      onOpenItem={(item) => {
        viewItem(item);
        onNavigate?.();
      }}
      onViewLogins={() => {
        store.run('decryption.openLogins');
        onNavigate?.();
      }}
    />
  );
};

export const VaultsPane = () => {
  const { refreshVaults, vaults } = useDecryptionApp();
  return <VaultsScreen vaults={vaults} onChanged={refreshVaults} />;
};

export const AccountsPane = () => {
  const { active } = useDecryptionApp();
  return <AccountsScreen key={active} />;
};

export const ToolbarPane = ({ store }: PaneProps) => {
  const { active, interactive, vaults, showVault, lock } = useDecryptionApp();
  const [floating] = useState(() => createFloatingWindowStore());
  const [dialogProtection] = useState(() => protectFloatingDialog(floating));
  const trigger = useRef<HTMLButtonElement>(null);
  const { dockedPaneId, dockToWorkspace, undockFromWorkspace } = useWorkspaceFloatingPane(
    floating,
    store,
    'decryption.codes'
  );

  const dock = () => {
    if (dockedPaneId) store.run('decryption.openCodes');
    else dockToWorkspace();
  };

  return (
    <header className="drag-region flex min-w-0 flex-1 items-center gap-2 border-b bg-sidebar px-3">
      <ShieldCheck aria-hidden="true" className="size-4 shrink-0 text-primary" />
      <strong className="truncate text-sm">Decryption</strong>
      <div className="ms-auto flex min-w-0 items-center gap-1.5 text-xs text-muted-foreground">
        <Vault aria-hidden="true" className="size-3.5 shrink-0" />
        {vaults.length > 1 ? (
          <select
            aria-label="Current vault"
            className="min-w-0 truncate rounded-md border bg-background px-1.5 py-1"
            value={active}
            onChange={(event) => void showVault(event.target.value)}
          >
            {vaults.map((vault) => (
              <option key={vault.name}>{vault.name}</option>
            ))}
          </select>
        ) : (
          <span className="truncate" title={`Current vault: ${active}`}>
            {active}
          </span>
        )}
      </div>
      <FloatingWindowTrigger
        store={floating}
        label="Floating codes"
        icon={Timer}
        buttonRef={trigger}
        onDock={dock}
        onUndock={undockFromWorkspace}
        className="shrink-0"
      />
      <Button onClick={lock} variant="outline" size="sm" className="h-7 shrink-0">
        <Lock className="size-3.5" />
        Lock Decryption
      </Button>
      {interactive && (
        <FloatingWindow
          store={dialogProtection.store}
          title="One-time codes"
          icon={Timer}
          anchorRef={trigger}
          onDock={dock}
          className="h-[min(26rem,calc(100dvh-5rem))] min-h-32 min-w-64 max-w-[calc(100dvw-2rem)] resize"
        >
          <CodesPane onNavigate={floating.closePopover} holdDialog={dialogProtection.holdDialog} />
        </FloatingWindow>
      )}
    </header>
  );
};
