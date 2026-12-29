import { Badge } from '@constructive-io/ui/badge';
import { Button } from '@constructive-io/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@constructive-io/ui/card';
import { Switch } from '@constructive-io/ui/switch';
import { Bot, Clock, Copy, History } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { toast } from 'sonner';

import type {
  AgentAccess,
  AgentActivity,
  AgentSharedItem,
  AgentStatus,
  Grant,
} from '../../../shared/api';
import { AgentAccessControl } from '../components/AgentAccessControl';
import { EmptyState, Page, PageHeader } from '../components/page';
import { dcrypt } from '../lib/ipc';

const EXAMPLE = 'dcrypt agent run --secret GITHUB_TOKEN=GitHub -- gh pr list';

const minutesLeft = (expiresAt: number): string => {
  const minutes = Math.max(0, Math.ceil((expiresAt - Date.now()) / 60_000));
  return minutes <= 1 ? 'under a minute left' : `${minutes} min left`;
};

const when = (iso: string): string => {
  const date = new Date(iso);
  const sameDay = date.toDateString() === new Date().toDateString();
  return sameDay
    ? date.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })
    : date.toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
};

const copyText = (text: string): void => {
  void dcrypt.clipboard.copy(text).then(() => toast.success('Copied'));
};

export const AgentsScreen = () => {
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [shared, setShared] = useState<AgentSharedItem[]>([]);
  const [grants, setGrants] = useState<Grant[]>([]);
  const [activity, setActivity] = useState<AgentActivity[]>([]);
  const [busy, setBusy] = useState(false);
  const [, setTick] = useState(0);

  const refresh = useCallback(async () => {
    try {
      const [s, items, g, a] = await Promise.all([
        dcrypt.agents.status(),
        dcrypt.agents.shared(),
        dcrypt.agents.grants(),
        dcrypt.agents.activity(),
      ]);
      setStatus(s);
      setShared(items);
      setGrants(g);
      setActivity(a);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void refresh();
    const stop = dcrypt.onAgentsChanged(() => void refresh());
    // keep the countdowns honest, and drop grants as they expire
    const timer = setInterval(() => {
      setTick((n) => n + 1);
      // a vault that locked meanwhile answers with an error; the lock screen says the rest
      void dcrypt.agents.grants().then(setGrants, () => undefined);
    }, 30_000);
    return () => {
      stop();
      clearInterval(timer);
    };
  }, [refresh]);

  const toggle = async (enabled: boolean) => {
    setBusy(true);
    try {
      const next = await dcrypt.agents.setEnabled(enabled);
      setStatus(next);
      if (next.error) toast.error(next.error);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  /** Run one change, say so if it failed, and show the state as it now is either way. */
  const act = async (change: () => Promise<void>, done?: string) => {
    try {
      await change();
      if (done) toast.success(done);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    }
    await refresh();
  };

  /** "Allow" is confirmed in a native dialog first, and may come back unchanged. */
  const setAccess = ({ item }: AgentSharedItem, access: AgentAccess) =>
    act(async () => {
      const now = await dcrypt.agents.setAccess(item.id, access);
      if (now !== access) return;
      toast.success(
        now === 'never'
          ? `Agents can no longer use “${item.title}”`
          : now === 'ask'
            ? `Agents must ask before using “${item.title}”`
            : `Agents may use “${item.title}” without asking`
      );
    });

  const unasked = shared.filter((entry) => entry.level === 'allow').length;
  const stateLine = !status
    ? ''
    : !status.enabled
      ? 'Off. No program can ask for anything.'
      : status.error
        ? `Could not start: ${status.error}`
        : status.serving
          ? unasked === 0
            ? 'On. Agents can ask; you approve each request.'
            : `On. Agents can ask; you approve each request, except for the ${
              unasked === 1 ? 'one item' : `${unasked} items`
            } you allow without asking.`
          : 'Starting…';

  return (
    <Page>
      <PageHeader title="Agents" description="Decide what programs on this computer may borrow." />

      <Card>
        <CardHeader>
          <div className="flex items-start justify-between gap-4">
            <div className="flex flex-col gap-1.5">
              <CardTitle>Agent access</CardTitle>
              <CardDescription>
                Let coding agents and scripts on this computer borrow a secret for one command,
                without ever seeing your master password. You choose which items they may use, and
                for each one whether they must ask you first.
              </CardDescription>
            </div>
            <Switch
              checked={status?.enabled ?? false}
              disabled={busy || !status}
              onCheckedChange={(checked) => void toggle(checked)}
              aria-label="Agent access"
            />
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-2 text-sm">
          <span className={status?.error ? 'text-destructive' : 'text-muted-foreground'}>{stateLine}</span>
          <p className="text-muted-foreground">
            Locking Decryption, or quitting it, cuts every agent off at once.
          </p>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>How an agent asks</CardTitle>
          <CardDescription>
            The dcrypt command puts the secret into that one command’s environment. It does not
            print it or write it to disk.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-2">
            <code className="flex-1 overflow-x-auto font-mono text-sm whitespace-nowrap">{EXAMPLE}</code>
            <Button variant="ghost" size="icon" onClick={() => copyText(EXAMPLE)} aria-label="Copy command">
              <Copy className="size-4" />
            </Button>
          </div>
          <p className="text-muted-foreground text-sm">
            Use <code className="font-mono">Title#field</code> when an item has several secret fields;{' '}
            <code className="font-mono">dcrypt agent list</code> shows an agent what it may ask for.
            Where a command’s output is captured, a value it prints is replaced by{' '}
            <code className="font-mono">[hidden:NAME]</code>, but a command can still give a value
            away on purpose: read the command in each request before you allow it.
          </p>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>What agents can use</CardTitle>
          <CardDescription>
            The only items an agent can reach, all from your personal vault. Everything else stays
            invisible to them: they cannot even tell it exists. “Ask me” items need your approval
            each time. “Allow” items are handed over without asking, to any program running as you,
            whenever Decryption is unlocked.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          {shared.length === 0 ? (
            <EmptyState
              icon={Bot}
              title="Nothing shared yet"
              description="Open an item of your personal vault and set “Agents” to “Ask me”."
            />
          ) : (
            shared.map((entry) => (
              <div
                key={entry.item.id}
                className="flex items-center justify-between gap-2 rounded-md border px-3 py-2"
              >
                <div className="flex min-w-0 items-center gap-2">
                  <span className="truncate font-medium">{entry.item.title}</span>
                  <Badge variant="secondary">{entry.item.kind.replace('_', ' ')}</Badge>
                </div>
                <AgentAccessControl
                  value={entry.level}
                  label={`What agents may do with ${entry.item.title}`}
                  onChange={(access) => void setAccess(entry, access)}
                />
              </div>
            ))
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex items-start justify-between gap-4">
            <div className="flex flex-col gap-1.5">
              <CardTitle>Allowed for now</CardTitle>
              <CardDescription>
                “Ask me” requests you allowed for an hour. Each covers one caller, in one folder,
                for one secret.
              </CardDescription>
            </div>
            {grants.length > 0 && (
              <Button variant="outline" size="sm" onClick={() => void act(() => dcrypt.agents.revokeAll())}>
                Revoke all
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          {grants.length === 0 ? (
            <EmptyState
              icon={Clock}
              title="Nothing allowed right now"
              description="Every request for an “Ask me” item will ask you first."
            />
          ) : (
            grants.map((grant) => (
              <div key={grant.id} className="flex items-center justify-between gap-2 rounded-md border px-3 py-2">
                <div className="flex min-w-0 flex-col">
                  <span className="truncate text-sm font-medium">
                    {grant.client} · {grant.itemTitle} › {grant.field}
                  </span>
                  <span className="truncate font-mono text-xs text-muted-foreground">{grant.cwd}</span>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <span className="text-xs text-muted-foreground">{minutesLeft(grant.expiresAt)}</span>
                  <Button variant="ghost" size="sm" onClick={() => void act(() => dcrypt.agents.revoke(grant.id))}>
                    Revoke
                  </Button>
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Activity</CardTitle>
          <CardDescription>
            Every secret an agent was given, and every change to what is shared. Callers name
            themselves, so treat the name as a label rather than proof.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-1">
          {activity.length === 0 ? (
            <EmptyState icon={History} title="No agent activity yet." />
          ) : (
            activity.map((entry) => (
              <div key={entry.id} className="flex items-baseline gap-3 border-b py-1.5 text-sm last:border-0">
                <span className="w-28 shrink-0 text-xs text-muted-foreground">{when(entry.occurredAt)}</span>
                <span className="min-w-0 flex-1 truncate">
                  {entry.action === 'agent_reveal' || entry.action === 'agent_reveal_allowed' ? (
                    <>
                      <span className="font-medium">{entry.actor ?? 'An agent'}</span> used{' '}
                      {entry.itemTitle ?? 'a deleted item'}
                      {entry.fieldName ? ` › ${entry.fieldName}` : ''}
                      {entry.action === 'agent_reveal_allowed' ? ', without asking' : ''}
                    </>
                  ) : (
                    <>
                      You{' '}
                      {entry.action === 'agent_unshare'
                        ? 'stopped agents using'
                        : entry.action === 'agent_allow'
                          ? 'let agents use, without asking,'
                          : 'let agents ask for'}{' '}
                      {entry.itemTitle ?? 'a deleted item'}
                    </>
                  )}
                </span>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </Page>
  );
};
