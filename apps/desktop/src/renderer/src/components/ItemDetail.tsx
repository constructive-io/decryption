import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle
} from '@constructive-io/ui/alert-dialog';
import { Badge } from '@constructive-io/ui/badge';
import { Button } from '@constructive-io/ui/button';
import { Input } from '@constructive-io/ui/input';
import { Progress } from '@constructive-io/ui/progress';
import { Separator } from '@constructive-io/ui/separator';
import { Spinner } from '@constructive-io/ui/spinner';
import { Check, Copy, Eye, EyeOff, Pencil, Plus, Star, Tag, Trash2, X } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { toast } from 'sonner';

import type { AgentAccess, TotpEntry, VaultFieldMeta, VaultItem, VaultTag } from '../../../shared/api';
import { copyWithTimeout, dcrypt } from '../lib/ipc';
import { loadVisibleFields } from '../lib/item-fields';
import { fieldLabel } from '../lib/item-labels';
import { errorText } from '../lib/passphrase-prompt';
import { AgentAccessControl, agentAccessMeans } from './AgentAccessControl';
import { BrandGlyph, useBrandIcons } from './BrandGlyph';

const KIND_LABEL: Record<string, string> = {
  login: 'Login',
  note: 'Secure note',
  card: 'Card',
  identity: 'Identity',
  wallet: 'Wallet',
  totp: 'One-time code',
  ssh_key: 'SSH key'
};

export const ItemDetail = ({
  item,
  onChanged,
  onDeleted
}: {
  item: VaultItem;
  onChanged: () => void;
  onDeleted: () => void;
}) => {
  // Keyed by item so a pending load never renders the previous item's fields.
  const [loaded, setLoaded] = useState<{
    itemId: string;
    fields: VaultFieldMeta[];
    values: Record<string, string>;
  }>({
    itemId: '',
    fields: [],
    values: {}
  });
  const loadVersion = useRef(0);
  const [urls, setUrls] = useState<string[]>([]);
  const [tags, setTags] = useState<VaultTag[]>([]);
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [newFieldName, setNewFieldName] = useState('');
  const [newFieldValue, setNewFieldValue] = useState('');
  const [newTag, setNewTag] = useState('');
  /** Non-null while a one-time code is being added to this item. */
  const [codeKey, setCodeKey] = useState<string | null>(null);
  const [totp, setTotp] = useState<TotpEntry | null>(null);
  /** The field being edited, and the value typed so far. */
  const [editing, setEditing] = useState<{
    name: string;
    value: string;
  } | null>(null);
  /** Non-null while the title is being renamed. */
  const [title, setTitle] = useState<string | null>(null);
  const [removing, setRemoving] = useState<VaultFieldMeta | null>(null);
  const icons = useBrandIcons([item.title]);
  /** Null where the item cannot be lent to agents: it is not in the personal vault. */
  const [agentAccess, setAgentAccess] = useState<AgentAccess | null>(null);
  const [settingAccess, setSettingAccess] = useState(false);

  const refresh = useCallback(async () => {
    const version = ++loadVersion.current;
    setRevealed({});
    setEditing(null);
    try {
      const [fields, nextUrls, nextTags, access] = await Promise.all([
        dcrypt.fields.list(item.id),
        dcrypt.organize.urls(item.id),
        dcrypt.organize.tags(item.id),
        dcrypt.agents.access(item.id)
      ]);
      const values = await loadVisibleFields(fields, (name) => dcrypt.fields.reveal(item.id, name));
      if (version !== loadVersion.current) return;
      setLoaded({ itemId: item.id, fields, values });
      setUrls(nextUrls);
      setTags(nextTags);
      setAgentAccess(access);
    } catch (err) {
      if (version === loadVersion.current) toast.error(errorText(err));
    }
  }, [item.id]);

  useEffect(() => {
    void refresh();
    return () => {
      loadVersion.current += 1;
    };
  }, [refresh]);

  const fields = loaded.itemId === item.id ? loaded.fields : [];
  const hasTotpSeed = fields.some((field) => field.purpose === 'totp_seed');

  useEffect(() => {
    if (!hasTotpSeed) {
      setTotp(null);
      return;
    }
    let cancelled = false;
    let timer: ReturnType<typeof setInterval> | undefined;
    const tick = async () => {
      try {
        const entry = await dcrypt.totp.code(item.id);
        if (cancelled) return;
        setTotp(entry);
        if (!entry) clearInterval(timer);
      } catch {
        // vault locked mid-refresh
      }
    };
    void tick();
    timer = setInterval(() => void tick(), 1000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [hasTotpSeed, item.id]);

  const attachCode = async () => {
    if (!codeKey) return;
    try {
      await dcrypt.totp.attach(item.id, codeKey);
      setCodeKey(null);
      toast.success('One-time code added');
      onChanged();
      await refresh();
    } catch (err) {
      toast.error(errorText(err));
    }
  };

  const toggleReveal = async (name: string) => {
    if (revealed[name] !== undefined) {
      setRevealed((prev) => {
        const next = { ...prev };
        delete next[name];
        return next;
      });
      return;
    }
    const value = await dcrypt.fields.reveal(item.id, name);
    setRevealed((prev) => ({ ...prev, [name]: value }));
  };

  const copyField = async (name: string) => {
    const value = revealed[name] ?? (await dcrypt.fields.reveal(item.id, name));
    copyWithTimeout(value);
    toast.success(`Copied ${name} — clipboard clears in 30s`);
  };

  /** Opens the editor on a field, revealing what is there to be edited. */
  const startEdit = async (field: VaultFieldMeta) => {
    const value = revealed[field.name] ?? (await dcrypt.fields.reveal(item.id, field.name));
    setEditing({ name: field.name, value });
  };

  const saveEdit = async (field: VaultFieldMeta) => {
    if (!editing) return;
    // same name and purpose, so the vault replaces the value in place and the
    // database keeps the previous one in the item's password history
    try {
      await dcrypt.fields.set(item.id, field.name, field.purpose, editing.value, field.concealed);
    } catch (err) {
      toast.error(errorText(err));
      return;
    }
    toast.success(`Updated ${field.name}`);
    onChanged();
    await refresh();
  };

  const removeField = async (field: VaultFieldMeta) => {
    setRemoving(null);
    try {
      await dcrypt.fields.remove(item.id, field.name);
    } catch (err) {
      toast.error(errorText(err));
      return;
    }
    toast.success(`Removed ${field.name}`);
    onChanged();
    await refresh();
  };

  const saveTitle = async () => {
    const next = title?.trim();
    if (next && next !== item.title) {
      await dcrypt.items.rename(item.id, next);
      onChanged();
    }
    setTitle(null);
  };

  const addField = async () => {
    if (!newFieldName.trim() || !newFieldValue) return;
    await dcrypt.fields.set(item.id, newFieldName.trim(), 'text', newFieldValue);
    setNewFieldName('');
    setNewFieldValue('');
    onChanged();
    await refresh();
  };

  const addTag = async () => {
    if (!newTag.trim()) return;
    await dcrypt.organize.tag(item.id, newTag.trim());
    setNewTag('');
    onChanged();
    await refresh();
  };

  const toggleFavorite = async () => {
    await dcrypt.items.favorite(item.id, !item.favorite);
    onChanged();
  };

  const changeAgentAccess = async (wanted: AgentAccess) => {
    setSettingAccess(true);
    try {
      // "allow" is confirmed in a native dialog first, and may come back unchanged
      const now = await dcrypt.agents.setAccess(item.id, wanted);
      setAgentAccess(now);
      if (now === wanted) {
        toast.success(
          now === 'never'
            ? `Agents can no longer use “${item.title}”`
            : now === 'ask'
              ? `Agents may ask for “${item.title}”. You approve each request.`
              : `Agents may use “${item.title}” without asking`
        );
      }
    } catch (err) {
      // the control keeps showing what is true
      toast.error(errorText(err));
    } finally {
      setSettingAccess(false);
    }
  };

  const trash = async () => {
    try {
      await dcrypt.items.trash(item.id);
    } catch (err) {
      setConfirmDelete(false);
      toast.error(errorText(err));
      return;
    }
    toast.success(`Moved "${item.title}" to trash`);
    setConfirmDelete(false);
    onDeleted();
  };

  return (
    <div className="flex h-full flex-col gap-4 overflow-y-auto p-6 [&>*]:shrink-0">
      <div className="flex items-start justify-between">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold tracking-tight">
            <BrandGlyph name={item.title} icon={icons[item.title]} className="size-6" />
            {title === null ? (
              <button
                className="rounded px-1 text-left hover:bg-muted"
                onClick={() => setTitle(item.title)}
                aria-label="Rename item"
              >
                {item.title}
              </button>
            ) : (
              <Input
                autoFocus
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                onBlur={() => void saveTitle()}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void saveTitle();
                  if (e.key === 'Escape') setTitle(null);
                }}
                className="h-9 text-lg font-semibold"
                aria-label="Item title"
              />
            )}
          </h2>
          <div className="mt-1 flex items-center gap-2">
            <Badge variant="secondary">{KIND_LABEL[item.kind] ?? item.kind}</Badge>
            {tags.map((tag) => (
              <Badge key={tag.id} variant="outline" className="gap-1">
                {tag.name}
                <button
                  onClick={() => {
                    void dcrypt.organize.untag(item.id, tag.name).then(() => {
                      onChanged();
                      return refresh();
                    });
                  }}
                  aria-label={`Remove tag ${tag.name}`}
                >
                  <X className="size-3" />
                </button>
              </Badge>
            ))}
          </div>
        </div>
        <div className="flex gap-1">
          <Button variant="ghost" size="icon" onClick={toggleFavorite} aria-label="Favorite">
            <Star className={`size-4 ${item.favorite ? 'fill-yellow-400 text-yellow-400' : ''}`} />
          </Button>
          <Button
            variant="ghost"
            size="icon"
            onClick={() => setConfirmDelete(true)}
            aria-label="Delete"
          >
            <Trash2 className="size-4 text-destructive" />
          </Button>
        </div>
      </div>

      {agentAccess !== null && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3">
          <span className="flex flex-col">
            <span className="text-sm font-medium">Agents</span>
            <span className="text-xs text-muted-foreground">{agentAccessMeans(agentAccess)}</span>
          </span>
          <AgentAccessControl
            value={agentAccess}
            disabled={settingAccess}
            onChange={(access) => void changeAgentAccess(access)}
          />
        </div>
      )}

      <Separator />

      {totp && (
        <div className="flex flex-col gap-2 rounded-lg border bg-muted/40 p-4">
          <span className="text-sm font-medium">One-time code</span>
          <div className="flex items-center justify-between">
            <span className="font-mono text-3xl tracking-widest">
              {totp.code.slice(0, Math.ceil(totp.code.length / 2))}{' '}
              {totp.code.slice(Math.ceil(totp.code.length / 2))}
            </span>
            <Button
              variant="ghost"
              size="icon"
              onClick={() => {
                copyWithTimeout(totp.code);
                toast.success('Code copied — clipboard clears in 30s');
              }}
              aria-label="Copy code"
            >
              <Copy className="size-4" />
            </Button>
          </div>
          <Progress value={(totp.remaining / totp.period) * 100} />
        </div>
      )}

      {!hasTotpSeed &&
        item.kind === 'login' &&
        loaded.itemId === item.id &&
        (codeKey === null ? (
          <Button variant="outline" className="self-start" onClick={() => setCodeKey('')}>
            <Plus className="size-4" /> One-time code
          </Button>
        ) : (
          <div className="flex items-end gap-2">
            <Input
              autoFocus
              placeholder="Setup key or otpauth:// link from the site"
              value={codeKey}
              onChange={(e) => setCodeKey(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void attachCode();
                if (e.key === 'Escape') setCodeKey(null);
              }}
              className="font-mono"
              aria-label="One-time code setup key"
            />
            <Button variant="outline" onClick={() => void attachCode()} disabled={!codeKey.trim()}>
              Add code
            </Button>
          </div>
        ))}

      <div className="flex flex-col gap-2 rounded-lg border p-3">
        {fields.map((field) => (
          <div key={field.id} className="flex flex-wrap items-center gap-2">
            <span className="w-24 shrink-0 break-words text-sm text-muted-foreground">
              {fieldLabel(field.name)}
            </span>
            <div className="min-w-40 flex-1">
              {editing?.name === field.name ? (
                <Input
                  autoFocus
                  value={editing.value}
                  onChange={(e) => setEditing({ name: field.name, value: e.target.value })}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') void saveEdit(field);
                    if (e.key === 'Escape') setEditing(null);
                  }}
                  className="font-mono"
                  aria-label={`${fieldLabel(field.name)} value`}
                />
              ) : (
                <Input
                  readOnly
                  type={field.concealed && revealed[field.name] === undefined ? 'password' : 'text'}
                  value={
                    revealed[field.name] !== undefined
                      ? revealed[field.name]
                      : field.concealed
                        ? '••••••••••••'
                        : (loaded.values[field.name] ?? '')
                  }
                  aria-label={`${fieldLabel(field.name)} value`}
                  className="min-w-0 font-mono"
                />
              )}
            </div>
            {field.concealed && editing?.name !== field.name && (
              <Button
                variant="ghost"
                size="icon"
                onClick={() => void toggleReveal(field.name)}
                aria-label={`${revealed[field.name] !== undefined ? 'Hide' : 'Reveal'} ${fieldLabel(field.name)}`}
              >
                {revealed[field.name] !== undefined ? (
                  <EyeOff className="size-4" />
                ) : (
                  <Eye className="size-4" />
                )}
              </Button>
            )}
            {editing?.name === field.name ? (
              <>
                <Button
                  variant="ghost"
                  size="icon"
                  onClick={() => void saveEdit(field)}
                  aria-label={`Save ${field.name}`}
                >
                  <Check className="size-4" />
                </Button>
                <Button
                  variant="ghost"
                  size="icon"
                  onClick={() => setEditing(null)}
                  aria-label="Cancel"
                >
                  <X className="size-4" />
                </Button>
              </>
            ) : (
              <>
                <Button
                  variant="ghost"
                  size="icon"
                  onClick={() => void copyField(field.name)}
                  aria-label={`Copy ${fieldLabel(field.name)}`}
                >
                  <Copy className="size-4" />
                </Button>
                <Button
                  variant="ghost"
                  size="icon"
                  onClick={() => void startEdit(field)}
                  aria-label={`Edit ${fieldLabel(field.name)}`}
                >
                  <Pencil className="size-4" />
                </Button>
                <Button
                  variant="ghost"
                  size="icon"
                  onClick={() => setRemoving(field)}
                  aria-label={`Remove ${field.name}`}
                >
                  <Trash2 className="size-4 text-destructive" />
                </Button>
              </>
            )}
          </div>
        ))}
        {!fields.length && (
          <p className="flex items-center justify-center gap-2 py-4 text-sm text-muted-foreground">
            {loaded.itemId !== item.id && <Spinner className="size-4" />}
            {loaded.itemId === item.id ? 'No fields yet.' : 'Loading saved fields…'}
          </p>
        )}
      </div>

      <div className="flex items-end gap-2">
        <Input
          placeholder="Field name"
          aria-label="New field name"
          value={newFieldName}
          onChange={(e) => setNewFieldName(e.target.value)}
          className="w-40"
        />
        <Input
          placeholder="Value"
          aria-label="New field value"
          type="password"
          value={newFieldValue}
          onChange={(e) => setNewFieldValue(e.target.value)}
        />
        <Button
          variant="outline"
          onClick={addField}
          disabled={!newFieldName.trim() || !newFieldValue}
        >
          <Plus className="size-4" /> Add field
        </Button>
      </div>

      {urls.length > 0 && (
        <>
          <Separator />
          <div className="flex flex-col gap-1">
            <span className="text-sm font-medium">Websites</span>
            {urls.map((url) => (
              <a
                key={url}
                href={url}
                target="_blank"
                rel="noreferrer"
                className="text-sm text-foreground underline decoration-primary underline-offset-4"
              >
                {url}
              </a>
            ))}
          </div>
        </>
      )}

      <div className="flex items-end gap-2">
        <Input
          placeholder="Add tag"
          aria-label="New tag"
          value={newTag}
          onChange={(e) => setNewTag(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && void addTag()}
          className="w-40"
        />
        <Button variant="outline" onClick={addTag} disabled={!newTag.trim()}>
          <Tag className="size-4" /> Add tag
        </Button>
      </div>

      <AlertDialog open={removing !== null} onOpenChange={(open) => !open && setRemoving(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove {removing?.name}?</AlertDialogTitle>
            <AlertDialogDescription>
              The value is deleted from the vault. A field has no trash to go to, so this cannot be
              undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={() => removing && void removeField(removing)}>
              Remove field
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={confirmDelete} onOpenChange={setConfirmDelete}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Move to trash?</AlertDialogTitle>
            <AlertDialogDescription>
              "{item.title}" will move to the trash. You can restore it later.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={() => void trash()}>Move to trash</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
};
