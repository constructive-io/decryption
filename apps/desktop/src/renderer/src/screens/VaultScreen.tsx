import { Button } from '@constructive-io/ui/button';
import { Input } from '@constructive-io/ui/input';
import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup
} from '@constructive-io/ui/resizable';
import { ScrollArea } from '@constructive-io/ui/scroll-area';
import { Plus, Search, Star, Trash2, Undo2 } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { toast } from 'sonner';

import type { ItemKind, VaultItem } from '../../../shared/api';
import { BrandGlyph, useBrandIcons } from '../components/BrandGlyph';
import { ItemDetail } from '../components/ItemDetail';
import { NewItemDialog } from '../components/NewItemDialog';
import { dcrypt } from '../lib/ipc';
import { ITEM_TYPES, itemLabel } from '../lib/item-labels';
import { errorText } from '../lib/passphrase-prompt';

type Filter = 'all' | 'favorites' | 'trash';

export const VaultScreen = ({
  focused,
  loginsOnly,
  vaultName,
  vaultRevision,
  onVaultChanged,
  initialItemId,
  onOpenItem,
  onViewCodes
}: {
  focused: boolean;
  loginsOnly: boolean;
  vaultName: string;
  vaultRevision: number;
  onVaultChanged: () => void;
  initialItemId?: string;
  onOpenItem: (item: VaultItem) => void;
  onViewCodes: () => void;
}) => {
  const [items, setItems] = useState<VaultItem[]>([]);
  const [selected, setSelected] = useState<VaultItem | null>(null);
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const [kind, setKind] = useState<ItemKind | 'all'>('all');
  const [loading, setLoading] = useState(true);
  const latestRequest = useRef(0);
  const [showNew, setShowNew] = useState(false);
  const searchInput = useRef<HTMLInputElement>(null);
  const icons = useBrandIcons(items.map((item) => item.title));

  const refresh = useCallback(async () => {
    const request = ++latestRequest.current;
    setLoading(true);
    try {
      let list: VaultItem[];
      if (query.trim() && filter !== 'trash') {
        list = await dcrypt.items.search(query.trim());
      } else {
        list = await dcrypt.items.list({ trashed: filter === 'trash' });
      }
      if (filter === 'favorites') list = list.filter((item) => item.favorite);
      const itemKind = loginsOnly ? 'login' : kind;
      if (itemKind !== 'all') list = list.filter((item) => item.kind === itemKind);
      // Trash search is local: the search endpoint only returns live items.
      if (query.trim() && filter === 'trash') {
        list = list.filter((item) => item.title.toLowerCase().includes(query.trim().toLowerCase()));
      }
      if (request !== latestRequest.current) return;
      setItems(list);
      setSelected(
        (current) => list.find((item) => item.id === (current?.id ?? initialItemId)) ?? null
      );
    } catch (err) {
      if (request === latestRequest.current) toast.error(errorText(err));
    } finally {
      if (request === latestRequest.current) setLoading(false);
    }
  }, [query, filter, kind, loginsOnly, initialItemId]);

  useEffect(() => {
    void refresh();
    return () => {
      latestRequest.current += 1;
    };
  }, [refresh, vaultRevision]);

  useEffect(() => {
    if (!dcrypt.onSealedAbsorbed) return;
    return dcrypt.onSealedAbsorbed((event) => {
      if (event.vault !== vaultName) return;
      if (event.absorbed > 0) {
        toast.success(`Absorbed ${event.absorbed} sealed item${event.absorbed === 1 ? '' : 's'}`);
        void refresh();
      }
      if (event.pending > 0) {
        toast.info(`${event.pending} sealed item${event.pending === 1 ? '' : 's'} awaiting approval`);
      }
    });
  }, [vaultName, refresh]);

  useEffect(() => {
    if (!focused) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'f') {
        event.preventDefault();
        searchInput.current?.focus();
        searchInput.current?.select();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [focused]);

  const restore = async (item: VaultItem) => {
    try {
      await dcrypt.items.restore(item.id);
    } catch (err) {
      toast.error(errorText(err));
      return;
    }
    toast.success(`Restored "${item.title}"`);
    onVaultChanged();
  };

  const destroy = async (item: VaultItem) => {
    try {
      await dcrypt.items.destroy(item.id);
    } catch (err) {
      toast.error(errorText(err));
      void refresh();
      return;
    }
    toast.success(`Deleted "${item.title}" permanently`);
    onVaultChanged();
  };

  return (
    <div className="flex h-full flex-col">
      <div className="shrink-0 border-b px-6 py-4">
        <h1 className="text-xl font-semibold">{loginsOnly ? 'Passwords & logins' : 'All items'}</h1>
        <p className="text-sm text-muted-foreground">
          {loginsOnly
            ? 'Saved website logins and passwords. Codes attached to a login stay with it.'
            : 'Logins, notes, cards, keys and standalone one-time codes in this vault.'}
        </p>
      </div>
      <ResizablePanelGroup orientation="horizontal" className="min-h-0 flex-1">
        <ResizablePanel defaultSize="35%" minSize="25%">
          <div className="flex h-full flex-col">
            <div className="flex items-center gap-2 border-b p-3">
              <div className="relative min-w-0 flex-1">
                <Search className="absolute left-2.5 top-2.5 size-4 text-muted-foreground" />
                <Input
                  ref={searchInput}
                  placeholder="Search…"
                  aria-label={filter === 'trash' ? 'Search trash titles' : 'Search items'}
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && items.length) {
                      setSelected(items[0]);
                    } else if (e.key === 'ArrowDown' && items.length) {
                      e.preventDefault();
                      const index = items.findIndex((item) => item.id === selected?.id);
                      setSelected(items[Math.min(index + 1, items.length - 1)]);
                    } else if (e.key === 'ArrowUp' && items.length) {
                      e.preventDefault();
                      const index = items.findIndex((item) => item.id === selected?.id);
                      setSelected(items[Math.max(index - 1, 0)]);
                    } else if (e.key === 'Escape') {
                      setQuery('');
                      searchInput.current?.blur();
                    }
                  }}
                  className="pl-8"
                />
              </div>
              <Button size="icon" onClick={() => setShowNew(true)} aria-label="New item">
                <Plus className="size-4" />
              </Button>
            </div>
            <div className="flex gap-1 border-b p-2">
              {(['all', 'favorites', 'trash'] as Filter[]).map((f) => (
                <Button
                  key={f}
                  variant={filter === f ? 'secondary' : 'ghost'}
                  size="sm"
                  onClick={() => setFilter(f)}
                  aria-pressed={filter === f}
                  className="capitalize"
                >
                  {f}
                </Button>
              ))}
            </div>
            {!loginsOnly && (
              <div className="border-b px-3 py-2">
                <label className="flex items-center gap-2 text-sm">
                  <span className="shrink-0 text-muted-foreground">Type</span>
                  <select
                    className="min-w-0 flex-1 rounded-md border bg-background px-2 py-1.5"
                    aria-label="Item type"
                    value={kind}
                    onChange={(e) => setKind(e.target.value as ItemKind | 'all')}
                  >
                    <option value="all">All types</option>
                    {ITEM_TYPES.map((entry) => (
                      <option key={entry.value} value={entry.value}>
                        {entry.label}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
            )}
            <ScrollArea className="flex-1">
              <div className="flex flex-col p-2">
                {items.map((item) => (
                  <div
                    key={item.id}
                    className={`flex rounded-md ${selected?.id === item.id ? 'bg-accent' : ''}`}
                  >
                    <button
                      onClick={() => setSelected(item)}
                      aria-pressed={selected?.id === item.id}
                      className="flex min-w-0 flex-1 items-center gap-2 rounded-md px-3 py-2 text-left text-sm hover:bg-accent focus-visible:outline-2 focus-visible:outline-ring"
                    >
                      <BrandGlyph name={item.title} icon={icons[item.title]} />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate font-medium">{item.title}</span>
                        <span className="block text-xs text-muted-foreground">
                          {itemLabel(item.kind)}
                        </span>
                      </span>
                      {item.favorite && (
                        <Star className="size-3.5 fill-yellow-400 text-yellow-400" />
                      )}
                    </button>
                    {filter === 'trash' && (
                      <span className="flex gap-1">
                        <Button
                          variant="ghost"
                          size="icon"
                          onClick={(e) => {
                            e.stopPropagation();
                            void restore(item);
                          }}
                          aria-label={`Restore ${item.title}`}
                        >
                          <Undo2 className="size-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          onClick={(e) => {
                            e.stopPropagation();
                            void destroy(item);
                          }}
                          aria-label={`Delete ${item.title} forever`}
                        >
                          <Trash2 className="size-3.5 text-destructive" />
                        </Button>
                      </span>
                    )}
                  </div>
                ))}
                {!items.length && (
                  <div
                    className="space-y-3 p-4 text-center text-sm text-muted-foreground"
                    role="status"
                  >
                    <p>
                      {loading
                        ? 'Loading…'
                        : query.trim()
                          ? `No matches for “${query.trim()}” in ${vaultName}.`
                          : filter === 'trash'
                            ? `Trash is empty in ${vaultName}.`
                            : filter === 'favorites'
                              ? `No favorites in this view of ${vaultName}.`
                              : `No ${loginsOnly ? 'passwords or logins' : kind === 'all' ? 'items' : itemLabel(kind).toLowerCase() + ' items'} saved in ${vaultName}.`}
                    </p>
                    {!loading &&
                      (query.trim() ? (
                        <Button variant="outline" size="sm" onClick={() => setQuery('')}>
                          Clear search
                        </Button>
                      ) : (
                        filter === 'all' && (
                          <Button size="sm" onClick={() => setShowNew(true)}>
                            {loginsOnly ? 'Add login' : 'Add item'}
                          </Button>
                        )
                      ))}
                    {!loading && loginsOnly && filter === 'all' && !query.trim() && (
                      <>
                        <p>Standalone one-time codes do not contain saved passwords.</p>
                        <Button variant="link" size="sm" onClick={onViewCodes}>
                          View one-time codes
                        </Button>
                      </>
                    )}
                  </div>
                )}
              </div>
            </ScrollArea>
          </div>
        </ResizablePanel>
        <ResizableHandle withHandle />
        <ResizablePanel defaultSize="65%">
          {selected ? (
            <ItemDetail
              key={selected.id}
              item={selected}
              onChanged={onVaultChanged}
              onDeleted={onVaultChanged}
            />
          ) : (
            <div className="flex h-full items-center justify-center text-sm text-muted-foreground">
              Select an item to view its details
            </div>
          )}
        </ResizablePanel>
        <NewItemDialog
          open={showNew}
          onOpenChange={setShowNew}
          onCreated={onOpenItem}
          onVaultChanged={onVaultChanged}
        />
      </ResizablePanelGroup>
    </div>
  );
};
