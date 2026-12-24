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
import { Copy } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { toast } from 'sonner';

import type { AgentActivity, AgentStatus, Grant, VaultItem } from '../../../shared/api';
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
  const [shared, setShared] = useState<VaultItem[]>([]);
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

  const unshare = (item: VaultItem) =>
    act(() => dcrypt.agents.setShared(item.id, false), `Agents can no longer ask for “${item.title}”`);

  const stateLine = !status
    ? ''
    : !status.enabled
      ? 'Off. No program can ask for anything.'
      : status.error
        ? `Could not start: ${status.error}`
        : status.serving
          ? 'On. Agents can ask; you approve each request.'
          : 'Starting…';

  return (
    <div className="flex h-full flex-col gap-4 overflow-y-auto p-6">
      <h2 className="text-xl font-semibold">Agents</h2>

      <Card>
        <CardHeader>
          <div className="flex items-start justify-between gap-4">
            <div className="flex flex-col gap-1.5">
              <CardTitle>Agent access</CardTitle>
              <CardDescription>
                Let coding agents and scripts on this computer borrow a secret for one command,
                without ever seeing your master password. You choose which items they may ask for,
                and you approve every request here.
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
            Use <code className="font-mono">Title#field</code> when an item has several secret fields.
            Read the command in each request before you allow it: a command that prints its
            environment would show the value to the agent.
          </p>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Shared items</CardTitle>
          <CardDescription>
            The only items an agent can ask for, all from your personal vault. Everything else
            stays invisible to them: they cannot even tell it exists.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          {shared.length === 0 ? (
            <p className="text-muted-foreground text-sm">
              Nothing is shared. Open an item of your personal vault and turn on “Agents may use
              this”.
            </p>
          ) : (
            shared.map((item) => (
              <div key={item.id} className="flex items-center justify-between gap-2 rounded-md border px-3 py-2">
                <div className="flex min-w-0 items-center gap-2">
                  <span className="truncate font-medium">{item.title}</span>
                  <Badge variant="secondary">{item.kind.replace('_', ' ')}</Badge>
                </div>
                <Button variant="outline" size="sm" onClick={() => void unshare(item)}>
                  Stop sharing
                </Button>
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
                Requests you allowed for an hour. Each covers one caller, in one folder, for one
                secret.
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
            <p className="text-muted-foreground text-sm">Nothing. Every request will ask you first.</p>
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
            <p className="text-muted-foreground text-sm">No agent activity yet.</p>
          ) : (
            activity.map((entry) => (
              <div key={entry.id} className="flex items-baseline gap-3 border-b py-1.5 text-sm last:border-0">
                <span className="w-28 shrink-0 text-xs text-muted-foreground">{when(entry.occurredAt)}</span>
                <span className="min-w-0 flex-1 truncate">
                  {entry.action === 'agent_reveal' ? (
                    <>
                      <span className="font-medium">{entry.actor ?? 'An agent'}</span> used{' '}
                      {entry.itemTitle ?? 'a deleted item'}
                      {entry.fieldName ? ` › ${entry.fieldName}` : ''}
                    </>
                  ) : (
                    <>
                      You {entry.action === 'agent_share' ? 'shared' : 'stopped sharing'}{' '}
                      {entry.itemTitle ?? 'a deleted item'} with agents
                    </>
                  )}
                </span>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
};
