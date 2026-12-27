import type { FloatingWindowStore } from '@constructive-workspace/chrome/floating-window';

export const protectFloatingDialog = (store: FloatingWindowStore) => {
  let dialogOpen = false;
  return {
    store: {
      ...store,
      closePopover: () => {
        if (!dialogOpen) store.closePopover();
      }
    },
    holdDialog: () => {
      dialogOpen = true;
      return () => {
        dialogOpen = false;
      };
    }
  };
};
