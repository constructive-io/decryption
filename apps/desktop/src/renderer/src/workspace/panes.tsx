import { Button } from '@constructive-io/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue
} from '@constructive-io/ui/select';
import { Separator } from '@constructive-io/ui/separator';
import {
  createFloatingWindowStore,
  FloatingWindow,
  FloatingWindowTrigger,
  useWorkspaceFloatingPane
} from '@constructive-workspace/chrome/floating-window';
import type { PaneProps } from '@constructive-workspace/core';
import { useWorkspace, useWorkspaceStore } from '@constructive-workspace/core/react';
import { LayoutTemplate, Lock, Search, Settings2, Timer, Vault } from 'lucide-react';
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
  const layoutName = useWorkspace((state) => state.layoutName);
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
    <header
      aria-label="Decryption toolbar"
      className="drag-region flex min-w-0 flex-1 items-center gap-2 border-b border-sidebar-border bg-sidebar px-2.5"
    >
      {vaults.length > 1 ? (
        <Select value={active} onValueChange={(name) => void showVault(name)}>
          <SelectTrigger size="sm" aria-label="Current vault" className="w-44 min-w-0">
            <Vault aria-hidden="true" className="size-3.5 shrink-0 text-primary" />
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {vaults.map((vault) => (
              <SelectItem key={vault.name} value={vault.name}>
                {vault.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      ) : (
        <span
          className="flex min-w-0 items-center gap-1.5 px-1 text-sm font-medium"
          title={`Current vault: ${active}`}
        >
          <Vault aria-hidden="true" className="size-3.5 shrink-0 text-primary" />
          <span className="truncate">{active}</span>
        </span>
      )}
      <Select value={layoutName} onValueChange={(name) => store.run('workspace.layout', { name })}>
        <SelectTrigger size="sm" aria-label="Layout" className="w-48 min-w-0 text-muted-foreground">
          <LayoutTemplate aria-hidden="true" className="size-3.5 shrink-0" />
          <SelectValue placeholder="Custom layout">
            {layoutName ? store.registry.layouts.get(layoutName)?.title : undefined}
          </SelectValue>
        </SelectTrigger>
        <SelectContent>
          {[...store.registry.layouts].map(([name, layout]) => (
            <SelectItem key={name} value={name}>
              {layout.title}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <div className="ms-auto flex shrink-0 items-center gap-1">
        <FloatingWindowTrigger
          store={floating}
          label="Floating codes"
          icon={Timer}
          buttonRef={trigger}
          onDock={dock}
          onUndock={undockFromWorkspace}
          className="shrink-0"
        />
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label="Settings"
          title="Settings"
          onClick={() => store.run('chrome.settings')}
        >
          <Settings2 aria-hidden="true" className="size-4" />
        </Button>
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label="Commands"
          title="Commands"
          onClick={() => store.run('workspace.overlay', { kind: 'chrome.palette' })}
        >
          <Search aria-hidden="true" className="size-4" />
        </Button>
        <Separator orientation="vertical" className="mx-1 h-4" />
        <Button onClick={lock} variant="outline" size="sm" className="shrink-0">
          <Lock className="size-3.5" />
          Lock Decryption
        </Button>
      </div>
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
