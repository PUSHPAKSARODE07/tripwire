import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "sonner";
import { Badge, Code } from "@/components/security";
import { PageHeader } from "@/components/Shell";
import { Button, ErrorNote, Load, Panel, Textarea } from "@/components/ui";
import { api, type Policy } from "@/lib/api";
import { cn, dateTime } from "@/lib/format";
import { useSession } from "@/lib/session";

interface Validation {
  valid: boolean;
  problems: string[];
  name?: string;
  blocked_by_default?: string[];
}

function Editor({ policy, isNew, onDone }: { policy: Policy; isNew: boolean; onDone: (id?: string) => void }) {
  const { isAdmin } = useSession();
  const client = useQueryClient();
  const start = isNew ? policy.yaml_text.replace(/^name: .*$/m, "name: my-policy") : policy.yaml_text;
  const [text, setText] = useState(start);
  const validate = useMutation({ mutationFn: () => api.post<Validation>("/policies/validate", { yaml_text: text }) });
  const refresh = (message: string) => (saved: Policy) => {
    toast.success(message);
    void client.invalidateQueries({ queryKey: ["policies"] });
    void client.invalidateQueries({ queryKey: ["firewall"] });
    onDone(saved.id);
  };
  const save = useMutation({
    mutationFn: async () => {
      const check = await validate.mutateAsync();
      if (!check.valid) throw new Error("invalid");
      return isNew ? api.post<Policy>("/policies", { yaml_text: text }) : api.put<Policy>(`/policies/${policy.id}`, { yaml_text: text });
    },
    onSuccess: refresh(isNew ? "Policy created" : "New version saved"),
  });
  const activate = useMutation({ mutationFn: () => api.post<Policy>(`/policies/${policy.id}/activate`), onSuccess: refresh("Policy activated") });
  const dirty = text !== start;
  const result = validate.data;
  return (
    <div className="space-y-4">
      <Textarea aria-label="Policy YAML" spellCheck={false} readOnly={!isAdmin} rows={28} className="font-mono text-[13px]" value={text} onChange={(e) => { setText(e.target.value); validate.reset(); save.reset(); }} />
      {result && (
        <div role="status" className={cn("rounded-md px-4 py-3 text-sm", result.valid ? "bg-allow-soft text-allow" : "bg-block-soft text-block")}>
          <p className="font-medium">{result.valid ? "The policy is valid." : "The policy cannot be used yet."}</p>
          {result.problems.length > 0 && <ul className="mt-1 list-disc pl-5">{result.problems.map((p) => <li key={p}>{p}</li>)}</ul>}
          {!!result.blocked_by_default?.length && <p className="mt-1">Not listed, so blocked: {result.blocked_by_default.join(", ")}</p>}
        </div>
      )}
      {save.error && save.error.message !== "invalid" && <ErrorNote error={save.error} />}
      {activate.error && <ErrorNote error={activate.error} />}
      <div className="flex flex-wrap gap-2">
        <Button variant="secondary" busy={validate.isPending && !save.isPending} onClick={() => validate.mutate()}>Validate</Button>
        {isAdmin && <Button busy={save.isPending} disabled={!isNew && !dirty} onClick={() => save.mutate()}>{isNew ? "Create policy" : "Save new version"}</Button>}
        {isAdmin && !isNew && !policy.is_active && <Button variant="approve" busy={activate.isPending} disabled={dirty} onClick={() => activate.mutate()}>Activate</Button>}
        {(dirty || isNew) && <Button variant="ghost" onClick={() => { setText(start); validate.reset(); if (isNew) onDone(); }}>{isNew ? "Cancel" : "Discard changes"}</Button>}
      </div>
      {policy.is_active && !isNew && isAdmin && <p className="text-sm text-muted">This policy is active, so a new version applies to the next action.</p>}
      {!isAdmin && <p className="text-sm text-muted">Only an administrator can change policies.</p>}
    </div>
  );
}

export default function Policies() {
  const { isAdmin } = useSession();
  const [selected, setSelected] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const policies = useQuery({ queryKey: ["policies"], queryFn: () => api.get<Policy[]>("/policies") });
  return (
    <>
      <PageHeader title="Policies" action={isAdmin && <Button variant="secondary" onClick={() => setCreating(true)}>New policy</Button>}>
        What each tool may do. A policy can be stricter than the built-in guarantees, never looser: payments always need a matching beneficiary, a matching amount and a person.
      </PageHeader>
      <Load query={policies}>
        {(data) => {
          const policy = data.find((p) => p.id === selected) ?? data[0];
          if (!policy) return null;
          return (
            <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,1fr)_20rem]">
              <Panel title={creating ? "New policy" : policy.name} description={creating ? "Starts as a copy. Give it its own name." : policy.description}>
                <Editor key={creating ? "new" : `${policy.id}-${policy.current_version}`} policy={policy} isNew={creating} onDone={(id) => { setCreating(false); if (id) setSelected(id); }} />
              </Panel>
              <div className="space-y-6">
                <Panel title="All policies" flush>
                  <ul className="divide-y border-t">
                    {data.map((p) => (
                      <li key={p.id}>
                        <button type="button" aria-current={p.id === policy.id && !creating} onClick={() => { setSelected(p.id); setCreating(false); }} className="flex w-full items-center justify-between gap-2 px-5 py-3 text-left text-sm hover:bg-sunken aria-[current=true]:bg-blue-soft">
                          <span><span className="font-medium">{p.name}</span><span className="block text-muted">Version {p.current_version}</span></span>
                          {p.is_active && <Badge kind="allow">Active</Badge>}
                        </button>
                      </li>
                    ))}
                  </ul>
                </Panel>
                <Panel title="Version history">
                  <ol className="space-y-3 text-sm">
                    {policy.versions.map((v) => (
                      <li key={v.version}>
                        <details>
                          <summary><span className="font-medium">Version {v.version}</span> <span className="text-muted">{dateTime(v.created_at)}</span></summary>
                          <Code className="break-all text-muted">{v.sha256}</Code>
                          <pre className="mt-2 max-h-64 overflow-auto rounded bg-sunken p-2 font-mono text-xs">{v.yaml_text}</pre>
                        </details>
                      </li>
                    ))}
                  </ol>
                </Panel>
              </div>
            </div>
          );
        }}
      </Load>
    </>
  );
}
