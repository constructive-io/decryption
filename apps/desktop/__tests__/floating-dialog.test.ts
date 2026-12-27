import { createFloatingWindowStore } from '@constructive-workspace/chrome/floating-window';
import { describe, expect, it } from 'vitest';

import { protectFloatingDialog } from '../src/renderer/src/workspace/floating-dialog';

describe('floating code dialogs', () => {
  it('ignores popover dismissal while a dialog is open and resumes it afterward', () => {
    const store = createFloatingWindowStore();
    const protection = protectFloatingDialog(store);
    store.open();
    const release = protection.holdDialog();
    protection.store.closePopover();
    expect(store.getState()).toMatchObject({ mode: 'popover', popoverOpen: true });

    release();
    protection.store.closePopover();
    expect(store.getState().popoverOpen).toBe(false);
  });

  it('leaves a user-pinned floating window pinned', () => {
    const store = createFloatingWindowStore();
    const protection = protectFloatingDialog(store);
    store.pin();
    const release = protection.holdDialog();
    protection.store.closePopover();
    release();
    expect(store.getState()).toMatchObject({ mode: 'pinned', pinnedOpen: true });
  });

  it('does not reopen a closed floating window when its dialog unmounts', () => {
    const store = createFloatingWindowStore();
    const protection = protectFloatingDialog(store);
    store.open();
    const release = protection.holdDialog();
    protection.store.close();
    release();
    expect(store.getState().popoverOpen).toBe(false);
  });
});
