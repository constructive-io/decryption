import { createChrome } from '@constructive-workspace/chrome';
import { createWorkspaceStore, dispatchKey, findPane, panesIn } from '@constructive-workspace/core';
import { describe, expect, it, vi } from 'vitest';

import { decryptionExtension } from '../src/renderer/src/workspace/extension';
import { openAsTabs } from '../src/renderer/src/workspace/tabbed-open';

const makeStore = (lock?: () => void) =>
  createWorkspaceStore({
    extensions: [createChrome(), decryptionExtension],
    frame: 'decryption.desktop',
    layout: 'decryption.default',
    services: lock ? { decryption: { lock } } : {}
  });

describe('Decryption workspace', () => {
  it('registers the desktop frame, visible panes, navigation commands and Decryption settings', () => {
    const { registry } = makeStore();
    expect(registry.refused).toEqual([]);
    expect(registry.frames.has('decryption.desktop')).toBe(true);
    expect(
      [...registry.panes]
        .filter(([id, pane]) => id.startsWith('decryption.') && !pane.internal)
        .map(([id, pane]) => [id, pane.title])
    ).toEqual([
      ['decryption.logins', 'Passwords & logins'],
      ['decryption.codes', 'One-time codes'],
      ['decryption.vault', 'All items'],
      ['decryption.vaults', 'Vaults & sharing'],
      ['decryption.agents', 'Agents'],
      ['decryption.accounts', 'Constructive connections'],
      ['decryption.tools', 'Crypto tools']
    ]);
    expect([...registry.commands.keys()].filter((id) => id.startsWith('decryption.'))).toEqual([
      'decryption.lock',
      'decryption.openLogins',
      'decryption.openCodes',
      'decryption.openVault',
      'decryption.openVaults',
      'decryption.openAgents',
      'decryption.openAccounts',
      'decryption.openTools'
    ]);
    expect(
      [...registry.settingsSections]
        .filter(([id]) => id.startsWith('decryption.'))
        .map(([id, section]) => [id, section.group])
    ).toEqual([
      ['decryption.vault', 'Decryption'],
      ['decryption.backup', 'Decryption'],
      ['decryption.danger', 'Decryption']
    ]);
  });

  it('opens logins by default and splits logins and codes in the overview', () => {
    const store = makeStore();
    expect(panesIn(store.getState().content).map((pane) => pane.kind)).toEqual([
      'decryption.logins'
    ]);
    store.run('workspace.layout', { name: 'decryption.overview' });
    expect(store.getState().content?.type).toBe('split');
    expect(panesIn(store.getState().content).map((pane) => pane.kind)).toEqual([
      'decryption.logins',
      'decryption.codes'
    ]);
  });

  it('opens a pane from an empty layout and reuses it when navigating again', () => {
    const store = makeStore();
    store.run('workspace.close');
    expect(panesIn(store.getState().content)).toEqual([]);
    store.run('decryption.openCodes');
    store.run('decryption.openLogins');
    store.run('decryption.openCodes');
    const state = store.getState();
    expect(panesIn(state.content).map((pane) => pane.kind)).toEqual([
      'decryption.codes',
      'decryption.logins'
    ]);
    expect(state.focus && findPane(state, state.focus)?.kind).toBe('decryption.codes');
  });

  it('dispatches mod+shift+l to the desktop lock action without changing the layout', () => {
    const lock = vi.fn();
    const store = makeStore(lock);
    const previous = store.getState();
    dispatchKey(store, 'ctrl+shift+l', { mac: false });
    expect(lock).toHaveBeenCalledOnce();
    expect(store.registry.commands.get('decryption.lock')?.title).toBe('Lock Decryption');
    expect(store.getState()).toBe(previous);
  });

  it('refuses to run the lock command without an available desktop lock action', () => {
    expect(() => makeStore().run('decryption.lock')).toThrow('Decryption is not available.');
  });

  it('opens panes as tabs unless a split direction is asked for', () => {
    const store = openAsTabs(makeStore());
    store.run('workspace.open', { kind: 'decryption.codes' });
    store.run('workspace.open', { kind: 'decryption.agents' });
    expect(store.getState().content?.type).toBe('tabs');
    store.run('workspace.open', { kind: 'decryption.tools', direction: 'row' });
    expect(panesIn(store.getState().content)).toHaveLength(4);
    expect(JSON.stringify(store.getState().content)).toContain('"split"');
  });
});
