import './styles.css';

import { initThemeMode } from '@constructive-workspace/chrome/settings';
import { readThemeMode, setThemeMode } from '@constructive-workspace/chrome/theme';
import React from 'react';
import { createRoot } from 'react-dom/client';

import { App } from './App';

const stopThemeSync = initThemeMode();
if (import.meta.hot) import.meta.hot.dispose(stopThemeSync);

const legacyTheme = localStorage.getItem('theme');
if (legacyTheme === 'light' || legacyTheme === 'dark') {
  if (readThemeMode() === 'system') setThemeMode(legacyTheme);
  localStorage.removeItem('theme');
}

createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
