import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { toast } from "sonner";
import { Badge, Code } from "@/components/security";
import { PageHeader } from "@/components/Shell";
import { Button, Dialog, ErrorNote, Field, Input, Load, Panel, Select, Table } from "@/components/ui";
import { api, API_URL, type User } from "@/lib/api";
import { words } from "@/lib/format";
import { useLinkState } from "@/lib/realtime";
import { useSession } from "@/lib/session";

interface Service { status: string; detail?: string }
export interface Health {
  api: Service & { uptime_seconds: number; environment: string };
  database: Service & { engine?: string; latency_ms?: number };
  redis: Service;
  websocket: Service & { connections: number };
  agent_provider: Service & { model?: string; provider?: string };
  cache: { hits: number; misses: number; hit_rate: number | null };
}

function NewUser({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const client = useQueryClient();
  const create = useMutation({
    mutationFn: (body: Record<string, FormDataEntryValue>) => api.post<User>("/users", body),
    onSuccess: (user) => { toast.success(`${user.display_name} can sign in now`); void client.invalidateQueries({ queryKey: ["users"] }); onOpenChange(false); },
  });
  const submit = (event: FormEvent<HTMLFormElement>) => { event.preventDefault(); create.mutate(Object.fromEntries(new FormData(event.currentTarget))); };
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="Add a person">
      <form onSubmit={submit} className="space-y-4">
        <Field label="Name"><Input name="display_name" required maxLength={80} /></Field>
        <Field label="Username" hint="Lowercase letters, digits, dots and dashes."><Input name="username" required minLength={3} maxLength={60} pattern="[a-z0-9][a-z0-9._\-]+" autoComplete="off" /></Field>
        <Field label="Role"><Select name="role" defaultValue="VIEWER"><option value="VIEWER">Viewer: reads dashboards and results</option><option value="ANALYST">Analyst: runs tests and decides approvals</option><option value="ADMIN">Admin: also manages people and policies</option></Select></Field>
        <Field label="Password" hint="At least 10 characters."><Input name="password" type="password" required minLength={10} maxLength={200} autoComplete="new-password" /></Field>
        {create.error && <ErrorNote error={create.error} />}
        <div className="flex justify-end gap-2"><Button variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button><Button type="submit" busy={create.isPending}>Add person</Button></div>
      </form>
    </Dialog>
  );
}

function People() {
  const { user: me } = useSession();
  const client = useQueryClient();
  const [open, setOpen] = useState(false);
  const users = useQuery({ queryKey: ["users"], queryFn: () => api.get<User[]>("/users") });
  const update = useMutation({
    mutationFn: ({ id, ...body }: { id: string; role?: string; is_active?: boolean }) => api.patch<User>(`/users/${id}`, body),
    onSuccess: () => { toast.success("Saved"); void client.invalidateQueries({ queryKey: ["users"] }); },
    onError: (error) => toast.error(error.message),
  });
  return (
    <Panel title="People" flush action={<Button size="sm" variant="secondary" onClick={() => setOpen(true)}>Add a person</Button>}>
      <Load query={users}>
        {(data) => (
          <Table label="People" head={["Name", "Role", "State", ""]}>
            {data.map((u) => (
              <tr key={u.id}>
                <td>{u.display_name}<span className="block text-muted">{u.username}</span></td>
                <td><Select aria-label={`Role of ${u.display_name}`} className="h-8 w-auto" disabled={u.id === me?.id || update.isPending} value={u.role} onChange={(e) => update.mutate({ id: u.id, role: e.target.value })}>{["ADMIN", "ANALYST", "VIEWER"].map((r) => <option key={r} value={r}>{words(r)}</option>)}</Select></td>
                <td><Badge kind={u.is_active ? "allow" : "quiet"}>{u.is_active ? "Active" : "Deactivated"}</Badge></td>
                <td className="text-right">{u.id !== me?.id && <Button size="sm" variant="ghost" disabled={update.isPending} onClick={() => update.mutate({ id: u.id, is_active: !u.is_active })}>{u.is_active ? "Deactivate" : "Activate"}</Button>}</td>
              </tr>
            ))}
          </Table>
        )}
      </Load>
      <NewUser open={open} onOpenChange={setOpen} />
    </Panel>
  );
}

function Logs() {
  const logs = useQuery({ queryKey: ["logs"], queryFn: () => api.get<Record<string, string | number>[]>("/system/logs?limit=60"), refetchInterval: 5000 });
  return (
    <Panel title="Live server log" description="The latest lines from this instance. Security evidence is in the audit logs instead.">
      <Load query={logs}>
        {(data) => (
          <ol className="max-h-96 space-y-1 overflow-auto rounded-md bg-sunken p-3 font-mono text-xs" tabIndex={0} aria-label="Server log">
            {data.map((l, i) => <li key={i} className="break-all"><span className="text-muted">{String(l.timestamp).slice(11, 23)}</span> <span className={["CRITICAL", "HIGH", "ERROR"].includes(String(l.severity)) ? "text-block" : ""}>{l.severity}</span> {l.message} {l.path && `${l.method} ${l.path} ${l.status} ${l.duration_ms} ms`} {l.outcome}</li>)}
          </ol>
        )}
      </Load>
    </Panel>
  );
}

const state = (s: string) => ({ ok: ["Working", "allow"], not_configured: ["Not configured", "quiet"], degraded: ["Using fallback", "approve"], error: ["Not responding", "block"] } as const)[s] ?? [s, "quiet"];

export default function Settings() {
  const { user, isAdmin } = useSession();
  const link = useLinkState();
  const health = useQuery({ queryKey: ["health"], queryFn: () => api.get<Health>("/system/health"), refetchInterval: 30_000 });
  return (
    <>
      <PageHeader title="Settings" />
      <div className="grid items-start gap-6 xl:grid-cols-2">
        <Panel title="System">
          <Load query={health}>
            {(data) => (
              <dl className="divide-y text-sm">
                {([
                  ["Server", data.api.status, `${words(data.api.environment)}, up for ${Math.round(data.api.uptime_seconds / 60)} min`],
                  ["Database", data.database.status, data.database.detail ?? `${data.database.engine}, ${data.database.latency_ms} ms`],
                  ["Redis", data.redis.status, data.redis.detail],
                  ["Local AI model", data.agent_provider.status, data.agent_provider.detail ?? data.agent_provider.model],
                  ["Live updates", link === "live" ? "ok" : "error", `${data.websocket.connections} connection(s)`],
                  ["Cache", "ok", `${data.cache.hits} hits, ${data.cache.misses} misses`],
                ] as const).map(([name, status, note]) => {
                  const [label, kind] = state(status);
                  return <div key={name} className="flex items-start justify-between gap-4 py-3"><dt><span className="font-medium">{name}</span>{note && <span className="block text-muted">{note}</span>}</dt><dd><Badge kind={kind}>{label}</Badge></dd></div>;
                })}
              </dl>
            )}
          </Load>
        </Panel>
        <Panel title="Your session">
          <dl className="divide-y text-sm">
            {[["Signed in as", user?.display_name], ["Role", words(user?.role ?? "")], ["Workspace", user?.is_demo ? "Private demo sandbox" : "Main"]].map(([k, v]) => <div key={k} className="flex justify-between py-2.5"><dt className="text-muted">{k}</dt><dd>{v}</dd></div>)}
            <div className="flex flex-wrap justify-between gap-2 py-2.5"><dt className="text-muted">Server address</dt><dd><Code>{API_URL}</Code></dd></div>
          </dl>
          <p className="mt-3 text-sm text-muted">Limits, the local model and Redis are set with environment variables on the server.</p>
        </Panel>
        {isAdmin && <People />}
        {isAdmin && <Logs />}
      </div>
    </>
  );
}
