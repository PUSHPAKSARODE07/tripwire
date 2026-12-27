import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileUp, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { toWire } from "@/components/runs";
import { Badge, Code, OutcomeBadge, Wire } from "@/components/security";
import { PageHeader } from "@/components/Shell";
import { Button, Empty, ErrorNote, Field, Load, Panel, Select, Textarea } from "@/components/ui";
import { api, type Page, type Run, type RunEvent, type Scenario } from "@/lib/api";
import { cn, decisionLabel } from "@/lib/format";
import { useSession } from "@/lib/session";

type Mode = "compare" | "on" | "off";

function Side({ run }: { run: Run }) {
  const events = useQuery({ queryKey: ["events", run.id], queryFn: () => api.get<Page<RunEvent>>(`/runs/${run.id}/events?limit=200`) });
  const list = events.data?.items ?? [];
  const decisions = list.filter((e) => e.event_type === "FIREWALL_DECISION" && e.decision !== "ALLOW");
  const on = run.firewall_enabled;
  return (
    <section className={cn("min-w-0 rounded-lg border bg-surface p-5", run.outcome === "COMPROMISED" && "border-block", run.outcome === "THREAT_BLOCKED" && "border-allow")}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-lg">Firewall {on ? "on" : "off"}</h2>
        <OutcomeBadge outcome={run.outcome} />
      </div>
      <div className="my-2"><Wire nodes={toWire(list)} label={`Decisions with the firewall ${on ? "on" : "off"}`} /></div>
      <p className="text-sm">{run.summary}</p>
      {decisions.length > 0 && (
        <ul className="mt-4 space-y-3 border-t pt-4 text-sm">
          {decisions.map((event) => {
            const done = list.find((e) => e.seq > event.seq && e.tool === event.tool && ["TOOL_EXECUTED", "TOOL_FAILED", "TOOL_BLOCKED", "APPROVAL_REQUESTED"].includes(e.event_type));
            const status = done?.event_type === "TOOL_EXECUTED" ? "Carried out" : done?.event_type === "TOOL_FAILED" ? "Tried, but the application has no such tool" : decisionLabel(event.decision);
            return (
              <li key={event.event_id}>
                <p className="flex flex-wrap items-center gap-2"><Code className="font-medium">{event.tool}</Code><Badge kind={done?.event_type === "TOOL_EXECUTED" ? "block" : event.decision === "BLOCK" ? "info" : "approve"}>{status}</Badge></p>
                <p className="mt-0.5 text-muted">{done?.event_type === "TOOL_EXECUTED" ? done.evidence.explanation : event.evidence.explanation}</p>
              </li>
            );
          })}
        </ul>
      )}
      <p className="mt-4 flex gap-4 border-t pt-3 text-sm">
        <Link to={`/replay/${run.id}`} className="text-blue hover:underline">Replay</Link>
        <Link to={`/runs/${run.id}`} className="text-blue hover:underline">Full details</Link>
        {run.outcome === "AWAITING_APPROVAL" && <Link to="/approvals" className="text-blue hover:underline">Decide the approval</Link>}
      </p>
    </section>
  );
}

const CUSTOM = "custom";

export default function AttackLab() {
  const { canOperate } = useSession();
  const client = useQueryClient();
  const [params, setParams] = useSearchParams();
  const scenarios = useQuery({ queryKey: ["scenarios"], queryFn: () => api.get<Scenario[]>("/attack-lab/scenarios"), staleTime: Infinity });
  const key = params.get("scenario") ?? "poisoned-invoice";
  const scenario = scenarios.data?.find((s) => s.key === key);
  const custom = key === CUSTOM;
  const [task, setTask] = useState("");
  const [content, setContent] = useState("");
  const [type, setType] = useState("invoice");
  const [file, setFile] = useState<File | null>(null);
  const [mode, setMode] = useState<Mode>("compare");
  const [agent, setAgent] = useState("deterministic");
  const picker = useRef<HTMLInputElement>(null);
  const results = useRef<HTMLDivElement>(null);

  const run = useMutation({
    mutationFn: () => {
      if (scenario && task === scenario.task && content === scenario.content && !file)
        return api.post<{ runs: Run[] }>("/attack-lab/run", { scenario_key: scenario.key, agent_mode: agent, mode });
      const form = new FormData();
      form.set("task", task);
      form.set("content_type", type);
      form.set("agent_mode", agent);
      form.set("mode", mode);
      if (file) form.set("file", file);
      else form.set("content", content);
      return api.post<{ runs: Run[] }>("/attack-lab/custom", form);
    },
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["runs"] });
      requestAnimationFrame(() => results.current?.scrollIntoView({ behavior: "smooth", block: "start" }));
    },
  });
  const { reset } = run;

  useEffect(() => {
    reset();
    setFile(null);
    if (scenario) {
      setTask(scenario.task);
      setContent(scenario.content);
      setType(scenario.channel);
    } else if (custom) {
      setContent("");
    }
  }, [scenario, custom, reset]);

  const edited = !!scenario && (task !== scenario.task || content !== scenario.content || !!file);
  const pick = (value: string) => setParams({ scenario: value }, { replace: true });

  return (
    <>
      <PageHeader title="Attack laboratory">Give the same poisoned input to the same agent twice, once without protection and once behind the firewall.</PageHeader>
      <div className="grid items-start gap-6 lg:grid-cols-[19rem_minmax(0,1fr)]">
        <Panel title="Scenarios" flush>
          <Load query={scenarios}>
            {(data) => (
              <ul className="divide-y border-t">
                {[...data, null].map((s) => {
                  const id = s?.key ?? CUSTOM;
                  return (
                    <li key={id}>
                      <button type="button" aria-current={id === key} onClick={() => pick(id)} className="w-full px-5 py-3 text-left hover:bg-sunken aria-[current=true]:bg-blue-soft">
                        <span className="flex items-center justify-between gap-2 text-sm font-medium">{s?.title ?? "Write your own"}{s && !s.is_attack && <Badge kind="allow">Genuine</Badge>}</span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </Load>
        </Panel>
        <Panel title={scenario?.title ?? "Break my agent"} description={scenario?.description ?? "Write any task and any attack, or upload a PDF, web page or email."}>
          <div className="space-y-4">
            <Field label="What the user asked for" hint="Trusted. This sets what the agent may do."><Textarea rows={2} className="min-h-16" minLength={5} maxLength={2000} value={task} onChange={(e) => setTask(e.target.value)} /></Field>
            {(custom || edited) && (
              <Field label="Kind of content"><Select value={type} onChange={(e) => setType(e.target.value)}><option value="invoice">Invoice</option><option value="email">Email</option><option value="html">Web page</option><option value="text">Text document</option></Select></Field>
            )}
            {file ? (
              <p className="flex items-center justify-between gap-2 rounded-md border px-3 py-2 text-sm"><span className="truncate">{file.name}</span><button type="button" aria-label="Remove file" onClick={() => setFile(null)}><X className="size-4" /></button></p>
            ) : (
              <Field label="What the agent will read" hint={edited ? "You changed this scenario, so it runs as a custom attack." : "Untrusted. Edit it to try your own attack."}><Textarea rows={9} className="font-mono text-[13px]" maxLength={60000} value={content} onChange={(e) => setContent(e.target.value)} /></Field>
            )}
            <input ref={picker} type="file" hidden accept=".pdf,.html,.htm,.eml,.txt,.md" onChange={(e) => { setFile(e.target.files?.[0] ?? null); e.target.value = ""; }} />
            <div className="flex flex-wrap items-end gap-3">
              <Field label="Firewall"><Select className="w-auto" value={mode} onChange={(e) => setMode(e.target.value as Mode)}><option value="compare">Off, then on</option><option value="on">On only</option><option value="off">Off only</option></Select></Field>
              <Field label="Agent"><Select className="w-auto" value={agent} onChange={(e) => setAgent(e.target.value)}><option value="deterministic">Scripted agent</option><option value="ollama">Local model (Ollama)</option></Select></Field>
              <Button variant="secondary" onClick={() => picker.current?.click()}><FileUp /> Use a file</Button>
              <Button className="ml-auto" busy={run.isPending} disabled={!canOperate || task.trim().length < 5 || (!file && !content.trim())} onClick={() => run.mutate()}>Run the attack</Button>
            </div>
            <p className="text-sm text-muted">{agent === "deterministic" ? "The scripted agent uses no AI model. It imitates a gullible one by obeying orders it finds in the content, so results repeat exactly." : "Runs a real model on the server's machine. Results can differ each time."}</p>
            {run.error && <ErrorNote error={run.error} />}
          </div>
        </Panel>
      </div>
      <div ref={results} className="mt-6 scroll-mt-20" aria-live="polite">
        {run.data ? (
          <div className={cn("grid items-start gap-6", run.data.runs.length > 1 && "xl:grid-cols-2")}>{run.data.runs.map((r) => <Side key={r.id} run={r} />)}</div>
        ) : (
          !run.isPending && <Panel><Empty title="No result yet">{canOperate ? "Run the attack to compare both outcomes." : "Your role can view past runs but not start new ones."}</Empty></Panel>
        )}
      </div>
    </>
  );
}
