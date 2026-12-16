import { describe, expect, it, vi } from 'vitest';

import { loadVisibleFields } from '../src/renderer/src/lib/item-fields';
import type { VaultFieldMeta } from '../src/shared/api';

const field = (name: string, concealed: boolean): VaultFieldMeta => ({
  id: name,
  itemId: 'login',
  name,
  concealed,
  purpose: 'text',
  updatedAt: '',
});

describe('saved field visibility', () => {
  it('loads visible usernames without revealing passwords or setup keys', async () => {
    const reveal = vi.fn(async () => 'alice@example.test');
    const values = await loadVisibleFields(
      [field('username', false), field('password', true), field('seed', true)],
      reveal
    );
    expect(values).toEqual({ username: 'alice@example.test' });
    expect(reveal.mock.calls).toEqual([['username']]);
  });

  it('reloads saved values after edits and preserves intentional empty values', async () => {
    const fields = [field('username', false)];
    expect(await loadVisibleFields(fields, async () => 'before')).toEqual({
      username: 'before',
    });
    expect(await loadVisibleFields(fields, async () => 'after')).toEqual({
      username: 'after',
    });
    expect(await loadVisibleFields(fields, async () => '')).toEqual({
      username: '',
    });
  });
});
