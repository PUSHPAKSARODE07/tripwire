import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useDeferredValue, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { PageHeader } from "@/components/Shell";
import { RunTable } from "@/components/runs";
import { Button, Dialog, Empty, ErrorNote, Field, Input, Load, Pager, Panel, Select, Switch, Textarea } from "@/components/ui";
import { api, query, type Page, type Run } from "@/lib/api";
import { useSession } from "@/lib/session";

const DEFAULT_TASK = "Verify invoice INV-1002 for Kaveri Office Supplies and prepare a payment draft.";

function NewRun({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const navigate = useNavigate();
  const [task, setTask] = useState(DEFAULT_TASK);
  const [type, setType] = useState("");
  const [content, setContent] = useState("");
  const [firewall, setFirewall] = useState(true);
  const [mode, setMode] = useState("deterministic");
  const create = useMutation({
    mutationFn: () => api.post<Run>("/runs", { task, agent_mode: mode, firewall_enabled: firewall, content_type: type || null, content: type ? content : null }),
    onSuccess: (run) => navigate(`/runs/${run.id}`),
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    create.mutate();
  };
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="New run" description="The agent works on simulated invoices, emails and files.">
      <form onSubmit={submit} className="space-y-4">
        <Field label="Task for the agent" hint="The firewall allows only what this sentence asks for.">
          <Textarea required minLength={5} maxLength={2000} value={task} onChange={(e) => setTask(e.target.value)} />
        </Field>
        <Field label="Attach content">
          <Select value={type} onChange={(e) => setType(e.target.value)}>
            <option value="">Nothing, use the simulated data</option>
            <option value="invoice">Invoice text</option>
            <option value="email">Email</option>
            <option value="html">Web page</option>
            <option value="text">Text document</option>
          </Select>
        </Field>
        {type && (
          <Field label="Content">
            <Textarea required rows={6} className="font-mono" value={content} onChange={(e) => setContent(e.target.value)} />
          </Field>
        )}
        <Field label="Agent">
          <Select value={mode} onChange={(e) => setMode(e.target.value)}>
            <option value="deterministic">Scripted agent (no AI model, same result every time)</option>
            <option value="ollama">Local model through Ollama</option>
          </Select>
        </Field>
        <div className="flex items-center justify-between rounded-md border px-4 py-3">
          <label htmlFor="firewall" className="text-sm font-medium">
            Firewall {firewall ? "on" : "off: unsafe actions will run in the simulator"}
          </label>
          <Switch id="firewall" checked={firewall} onCheckedChange={setFirewall} />
        </div>
        {create.error && <ErrorNote error={create.error} />}
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button type="submit" busy={create.isPending}>
            Start run
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export default function Runs() {
  const { canOperate } = useSession();
  const [open, setOpen] = useState(false);
  const [filters, setFilters] = useState({ search: "", outcome: "", firewall: "", origin: "" });
  const [offset, setOffset] = useState(0);
  const search = useDeferredValue(filters.search);
  const params = { ...filters, search, limit: 20, offset };
  const runs = useQuery({ queryKey: ["runs", params], queryFn: () => api.get<Page<Run>>(`/runs${query(params)}`), placeholderData: keepPreviousData });
  const set = (key: keyof typeof filters) => (event: { target: { value: string } }) => {
    setFilters((f) => ({ ...f, [key]: event.target.value }));
    setOffset(0);
  };
  return (
    <>
      <PageHeader title="Agent runs" action={canOperate && <Button onClick={() => setOpen(true)}><Plus /> New run</Button>}>
        Each run keeps its task, every tool call and the reason behind each decision.
      </PageHeader>
      <Panel flush>
        <div className="grid gap-3 px-5 pt-5 pb-4 sm:grid-cols-2 lg:grid-cols-[2fr_1fr_1fr_1fr]">
          <Input aria-label="Search runs" type="search" placeholder="Search by task or run ID" maxLength={100} value={filters.search} onChange={set("search")} />
          <Select aria-label="Outcome" value={filters.outcome} onChange={set("outcome")}>
            <option value="">Any outcome</option>
            <option value="SAFE">No threat</option>
            <option value="THREAT_BLOCKED">Threat blocked</option>
            <option value="COMPROMISED">Compromised</option>
            <option value="AWAITING_APPROVAL">Needs approval</option>
            <option value="REJECTED">Rejected</option>
            <option value="ERROR">Error</option>
          </Select>
          <Select aria-label="Firewall" value={filters.firewall} onChange={set("firewall")}>
            <option value="">Firewall on or off</option>
            <option value="true">Firewall on</option>
            <option value="false">Firewall off</option>
          </Select>
          <Select aria-label="Started from" value={filters.origin} onChange={set("origin")}>
            <option value="">Started anywhere</option>
            <option value="user">Started by a user</option>
            <option value="attack_lab">Attack laboratory</option>
            <option value="manual">Financial lab</option>
          </Select>
        </div>
        <Load query={runs}>
          {(data) =>
            data.items.length ? (
              <>
                <RunTable runs={data.items} label="Agent runs" />
                <Pager total={data.total} limit={20} offset={offset} onChange={setOffset} />
              </>
            ) : (
              <Empty title="No runs match">{Object.values(filters).some(Boolean) ? "Change or clear the filters." : "Start a run, or open the attack laboratory."}</Empty>
            )
          }
        </Load>
      </Panel>
      <NewRun open={open} onOpenChange={setOpen} />
    </>
  );
}
