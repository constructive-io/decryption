import {
  API_VERSION,
  column,
  content,
  defineCommand,
  defineExtension,
  definePane,
  fixed,
  pane,
  row
} from '@constructive-workspace/core';
import {
  Archive,
  Bot,
  KeyRound,
  Layers,
  Timer,
  TriangleAlert,
  UserRound,
  Vault,
  Wrench
} from 'lucide-react';

import { AgentsScreen } from '../screens/AgentsScreen';
import { ToolsScreen } from '../screens/ToolsScreen';
import { AccountsPane, CodesPane, LoginsPane, ToolbarPane, VaultPane, VaultsPane } from './panes';
import { BackupSettings, DangerSettings, VaultSettings } from './settings';

declare module '@constructive-workspace/core' {
  interface WorkspaceServices {
    decryption?: { lock: () => void };
  }
}

const open = (title: string, kind: string) =>
  defineCommand({
    title,
    run(store) {
      store.run('workspace.open', { kind, tab: true });
    }
  });

export const decryptionExtension = defineExtension({
  id: 'decryption',
  apiVersion: API_VERSION,
  panes: {
    logins: definePane({
      title: 'Passwords & logins',
      icon: KeyRound,
      single: true,
      Visual: LoginsPane
    }),
    codes: definePane({
      title: 'One-time codes',
      icon: Timer,
      single: true,
      Visual: () => <CodesPane />
    }),
    vault: definePane({ title: 'All items', icon: Layers, single: true, Visual: VaultPane }),
    vaults: definePane({
      title: 'Vaults & sharing',
      icon: Vault,
      single: true,
      Visual: VaultsPane
    }),
    agents: definePane({ title: 'Agents', icon: Bot, single: true, Visual: AgentsScreen }),
    accounts: definePane({
      title: 'Constructive connections',
      icon: UserRound,
      single: true,
      Visual: AccountsPane
    }),
    tools: definePane({ title: 'Crypto tools', icon: Wrench, single: true, Visual: ToolsScreen }),
    toolbar: definePane({
      title: 'Decryption toolbar',
      frame: 'none',
      internal: true,
      Visual: ToolbarPane
    })
  },
  frames: {
    desktop: {
      title: 'Decryption workspace',
      build: () =>
        column(
          pane('decryption.toolbar', { size: fixed(42), locked: true }),
          row(
            pane('chrome.sidebar', { size: 'auto', locked: true }),
            column(
              pane('chrome.topbar', { size: fixed(40), locked: true }),
              content(),
              pane('chrome.commandline', { size: fixed(34), locked: true })
            )
          )
        )
    }
  },
  layouts: {
    default: { title: 'Passwords & logins', build: () => pane('decryption.logins') },
    overview: {
      title: 'Vault overview',
      build: () => row(pane('decryption.logins'), pane('decryption.codes'))
    }
  },
  commands: {
    lock: defineCommand({
      title: 'Lock Decryption',
      history: false,
      run(_store, _args, { services }) {
        if (!services.decryption) throw new Error('Decryption is not available.');
        services.decryption.lock();
      }
    }),
    openLogins: open('Open passwords & logins', 'decryption.logins'),
    openCodes: open('Open one-time codes', 'decryption.codes'),
    openVault: open('Open all items', 'decryption.vault'),
    openVaults: open('Open vaults & sharing', 'decryption.vaults'),
    openAgents: open('Open agents', 'decryption.agents'),
    openAccounts: open('Open Constructive connections', 'decryption.accounts'),
    openTools: open('Open crypto tools', 'decryption.tools')
  },
  keys: [{ key: 'mod+shift+l', command: 'decryption.lock' }],
  settingsSections: {
    vault: { title: 'Vault', group: 'Decryption', icon: Vault, Visual: VaultSettings },
    backup: { title: 'Backup', group: 'Decryption', icon: Archive, Visual: BackupSettings },
    danger: {
      title: 'Danger zone',
      group: 'Decryption',
      icon: TriangleAlert,
      Visual: DangerSettings
    }
  }
});
