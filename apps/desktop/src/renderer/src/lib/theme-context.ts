import {
  resolveDarkMode,
  useThemeMode as useWorkspaceThemeMode
} from '@constructive-workspace/chrome/theme';
import { useSyncExternalStore } from 'react';

const subscribeSystemTheme = (listener: () => void) => {
  const scheme = window.matchMedia('(prefers-color-scheme: dark)');
  scheme.addEventListener('change', listener);
  return () => scheme.removeEventListener('change', listener);
};

export const useThemeMode = () => {
  const { themeMode, setThemeMode } = useWorkspaceThemeMode();
  const systemDark = useSyncExternalStore(
    subscribeSystemTheme,
    () => resolveDarkMode('system'),
    () => false
  );
  return {
    themeMode,
    setThemeMode,
    dark: themeMode === 'system' ? systemDark : themeMode === 'dark'
  };
};
