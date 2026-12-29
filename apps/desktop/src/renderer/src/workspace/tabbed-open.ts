import type { WorkspaceStore } from '@constructive-workspace/core';

/** Opens panes as tabs unless a split is asked for, so navigating never narrows the pane in view. */
export const openAsTabs = (store: WorkspaceStore): WorkspaceStore => {
  const run = store.run as (...args: unknown[]) => unknown;
  store.run = ((command: unknown, args: unknown = {}, options?: unknown) =>
    run(
      command,
      command === 'workspace.open' && typeof args === 'object' && !(args && 'direction' in args)
        ? { tab: true, ...args }
        : args,
      options
    )) as WorkspaceStore['run'];
  return store;
};
