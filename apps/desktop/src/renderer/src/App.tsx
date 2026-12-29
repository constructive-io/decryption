import { PortalRoot } from '@constructive-io/ui/portal';
import { Toaster } from '@constructive-io/ui/sonner';
import { TooltipProvider } from '@constructive-io/ui/tooltip';
import { createChrome } from '@constructive-workspace/chrome';
import { WorkspaceDrawerProvider } from '@constructive-workspace/chrome/drawers';
import { createWorkspaceStore } from '@constructive-workspace/core';
import { Workspace, WorkspaceProvider } from '@constructive-workspace/core/react';
import { useCallback, useEffect, useState } from 'react';
import { toast } from 'sonner';

import { version } from '../../../package.json';
import { type DoorState, VaultDoors } from './components/VaultDoors';
import { dcrypt } from './lib/ipc';
import { errorText } from './lib/passphrase-prompt';
import { useThemeMode } from './lib/theme-context';
import { UnlockScreen } from './screens/UnlockScreen';
import { DecryptionAppProvider } from './workspace/context';
import { decryptionExtension } from './workspace/extension';
import { openAsTabs } from './workspace/tabbed-open';

type Phase = 'locked' | 'opening' | 'unlocked' | 'closing';

const UnlockedWorkspace = ({
  phase,
  lock,
  onLocked
}: {
  phase: Exclude<Phase, 'locked'>;
  lock: () => void;
  onLocked: () => void;
}) => {
  const [store] = useState(() =>
    openAsTabs(
      createWorkspaceStore({
        extensions: [createChrome({ about: { name: 'Decryption', version } }), decryptionExtension],
        frame: 'decryption.desktop',
        layout: 'decryption.default',
        services: { decryption: { lock } }
      })
    )
  );

  return (
    <div
      className={`h-full ${phase === 'opening' ? 'dcrypt-vault-settle' : ''}`}
      data-dcrypt-closing={phase === 'closing' || undefined}
      inert={phase !== 'unlocked'}
    >
      <TooltipProvider delay={350}>
        <WorkspaceProvider store={store}>
          <DecryptionAppProvider lock={lock} onLocked={onLocked} interactive={phase === 'unlocked'}>
            <WorkspaceDrawerProvider>
              <Workspace
                store={store}
                className="h-full flex-col bg-muted/60 text-foreground [&_[data-workspace-node=content]]:p-2.5 [&_[data-workspace-node=content]_[data-workspace-split]]:gap-2.5"
              />
            </WorkspaceDrawerProvider>
          </DecryptionAppProvider>
        </WorkspaceProvider>
      </TooltipProvider>
    </div>
  );
};

export const App = () => {
  const { dark } = useThemeMode();
  const [phase, setPhase] = useState<Phase>('locked');
  const [working, setWorking] = useState(false);

  const onLocked = useCallback(() => {
    setPhase((current) => (current === 'opening' || current === 'unlocked' ? 'closing' : current));
  }, []);

  useEffect(() => dcrypt.onLocked(onLocked), [onLocked]);

  useEffect(() => {
    let active = true;
    void dcrypt.vault
      .status()
      .then((status) => {
        if (active && status.unlocked) {
          setPhase((current) => (current === 'locked' ? 'unlocked' : current));
        }
      })
      .catch((err) => {
        if (active) toast.error(errorText(err));
      });
    return () => {
      active = false;
    };
  }, []);

  const lock = useCallback(() => {
    onLocked();
    void dcrypt.vault.lock().catch((err) => toast.error(errorText(err)));
  }, [onLocked]);

  const doorState: DoorState =
    phase === 'opening' ? 'opening' : phase === 'closing' ? 'closing' : 'closed';
  const settled = useCallback(() => {
    setWorking(false);
    setPhase((current) => (current === 'opening' ? 'unlocked' : 'locked'));
  }, []);

  return (
    <div className="relative h-screen overflow-hidden">
      {phase !== 'locked' && <UnlockedWorkspace phase={phase} lock={lock} onLocked={onLocked} />}
      {phase !== 'unlocked' && (
        <VaultDoors state={doorState} working={working} onRest={settled}>
          <UnlockScreen
            onUnlocked={() => {
              setWorking(false);
              setPhase('opening');
            }}
            onWorkingChange={setWorking}
          />
        </VaultDoors>
      )}
      <PortalRoot />
      <Toaster theme={dark ? 'dark' : 'light'} position="bottom-right" />
    </div>
  );
};
