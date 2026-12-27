import { useWorkspaceStore } from '@constructive-workspace/core/react';
import { createContext, type ReactNode, useCallback, useContext, useEffect, useState } from 'react';
import { toast } from 'sonner';

import type { VaultInfo, VaultItem } from '../../../shared/api';
import { dcrypt } from '../lib/ipc';
import { errorText, usePassphrasePrompt } from '../lib/passphrase-prompt';

type DecryptionApp = {
  interactive: boolean;
  vaults: VaultInfo[];
  active: string;
  refreshVaults: () => void;
  vaultRevision: number;
  notifyVaultChanged: () => void;
  showVault: (name: string) => Promise<void>;
  lock: () => void;
  openItem: VaultItem | null;
  openItemRevision: number;
  viewItem: (item: VaultItem) => void;
  onLocked: () => void;
};

const DecryptionContext = createContext<DecryptionApp | null>(null);

export const DecryptionAppProvider = ({
  children,
  interactive,
  lock,
  onLocked
}: {
  children: ReactNode;
  interactive: boolean;
  lock: () => void;
  onLocked: () => void;
}) => {
  const store = useWorkspaceStore();
  const [vaults, setVaults] = useState<VaultInfo[]>([]);
  const [vaultRevision, setVaultRevision] = useState(0);
  const notifyVaultChanged = useCallback(() => setVaultRevision((revision) => revision + 1), []);
  const [itemRequest, setItemRequest] = useState<{
    item: VaultItem;
    vault: string;
    revision: number;
  } | null>(null);
  const { attempt, prompt } = usePassphrasePrompt();

  const refreshVaults = useCallback(() => {
    void dcrypt.vaults
      .list()
      .then(setVaults)
      .catch((err) => toast.error(errorText(err)));
  }, []);
  useEffect(refreshVaults, [refreshVaults]);

  const active = vaults.find((vault) => vault.active)?.name ?? 'personal';
  const currentRequest = itemRequest?.vault === active ? itemRequest : null;
  const showVault = (name: string) =>
    attempt(async (passphrase) => {
      await dcrypt.vaults.select(name, passphrase);
      setItemRequest(null);
      refreshVaults();
    });
  const viewItem = (item: VaultItem) => {
    setItemRequest((previous) => ({
      item,
      vault: active,
      revision: (previous?.revision ?? 0) + 1
    }));
    store.run('workspace.open', {
      kind: item.kind === 'login' ? 'decryption.logins' : 'decryption.vault',
      tab: true
    });
  };

  return (
    <DecryptionContext.Provider
      value={{
        interactive,
        vaults,
        active,
        refreshVaults,
        vaultRevision,
        notifyVaultChanged,
        showVault,
        lock,
        openItem: currentRequest?.item ?? null,
        openItemRevision: currentRequest?.revision ?? 0,
        viewItem,
        onLocked
      }}
    >
      {children}
      {interactive && prompt}
    </DecryptionContext.Provider>
  );
};

export const useDecryptionApp = () => {
  const app = useContext(DecryptionContext);
  if (!app) throw new Error('Decryption workspace is not mounted.');
  return app;
};
