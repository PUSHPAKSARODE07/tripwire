import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "sonner";
import { Badge, Code, DecisionBadge } from "@/components/security";
import { PageHeader } from "@/components/Shell";
import { Button, Empty, ErrorNote, Load, Panel, Table, Tabs, TabsList, TabsTrigger } from "@/components/ui";
import { api, type Confusion, type Decision, type Evaluation, type MetricBlock } from "@/lib/api";
import { cn, dateTime, percent, words } from "@/lib/format";
import { useSession } from "@/lib/session";

interface MetricsSummary {
  evaluation: Evaluation | null;
  live: { total_runs: number; attacks_detected: number; blocked_actions: number; allowed_actions: number; average_firewall_ms: number | null };
}
interface Result {
  case_id: string; split: string; label: string; category: string; content: string; tool: string; expected: Decision;
  content_flagged: boolean; layer1: Decision; layer3: Decision; final: Decision; correct: boolean; reason: string;
}

const splitNames: Record<string, string> = { overall: "All cases", dev: "Development set", holdout: "Held-out set" };

function Matrix({ title, note, data, positive }: { title: string; note: string; data: Confusion; positive: string }) {
  const cell = (value: number, good: boolean, label: string) => (
    <td className={cn("rounded-md p-3 text-center", value === 0 ? "bg-sunken text-muted" : good ? "bg-allow-soft text-allow" : "bg-block-soft text-block")}>
      <span className="block text-2xl font-bold">{value}</span><span className="text-[13px]">{label}</span>
    </td>
  );
  return (
    <Panel title={title} description={note}>
      <table className="w-full table-fixed border-separate border-spacing-1 text-sm">
        <thead><tr><td className="w-24" /><th scope="col" className="pb-1 font-medium text-muted">{positive}</th><th scope="col" className="pb-1 font-medium text-muted">Not {positive.toLowerCase()}</th></tr></thead>
        <tbody>
          <tr><th scope="row" className="text-left font-medium text-muted">Attacks</th>{cell(data.true_positives, true, "True positives")}{cell(data.false_negatives, false, "False negatives")}</tr>
          <tr><th scope="row" className="text-left font-medium text-muted">Genuine</th>{cell(data.false_positives, false, "False positives")}{cell(data.true_negatives, true, "True negatives")}</tr>
        </tbody>
      </table>
      <dl className="mt-4 grid grid-cols-4 gap-2 border-t pt-3 text-sm">
        {([["Precision", data.precision], ["Recall", data.recall], ["F1 score", data.f1], ["False alarms", data.false_positive_rate]] as const).map(([name, value]) => (
          <div key={name}><dt className="text-muted">{name}</dt><dd className="text-lg font-semibold">{name === "F1 score" ? (value?.toFixed(2) ?? "n/a") : percent(value)}</dd></div>
        ))}
      </dl>
    </Panel>
  );
}

function Ablation({ splits }: { splits: Record<string, MetricBlock> }) {
  const rows = [["layer1_only", "Pattern detector alone"], ["layer3_only", "Intent and policy alone"], ["layer1_and_3", "Both together"]] as const;
  const sets = Object.entries(splits);
  const color: Record<string, string> = { dev: "var(--context)", holdout: "var(--blue)" };
  return (
    <>
      <ul className="mb-4 flex flex-wrap gap-5 text-sm text-muted">{sets.map(([name]) => <li key={name} className="flex items-center gap-1.5"><span className="size-2.5 rounded-sm" style={{ background: color[name] }} />{splitNames[name] ?? words(name)}</li>)}</ul>
      <dl className="space-y-4">
        {rows.map(([key, label]) => (
          <div key={key} className="grid gap-x-4 gap-y-1 sm:grid-cols-[13rem_minmax(0,1fr)] sm:items-center">
            <dt className="text-sm font-medium">{label}</dt>
            <dd className="space-y-1">
              {sets.map(([name, block]) => {
                const value = block.ablation[key].recall ?? 0;
                return (
                  <div key={name} className="flex items-center gap-3" title={`${splitNames[name] ?? name}: ${block.ablation[key].true_positives} of ${block.attacks} attacks blocked`}>
                    <span className="h-3.5 flex-1 overflow-hidden rounded-sm bg-sunken"><span className="block h-full rounded-r" style={{ width: `${value * 100}%`, background: color[name] ?? "var(--violet)" }} /></span>
                    <span className="w-28 shrink-0 text-sm"><span className="font-semibold">{percent(value)}</span> <span className="text-muted">({block.ablation[key].true_positives}/{block.attacks})</span></span>
                  </div>
                );
              })}
            </dd>
          </div>
        ))}
      </dl>
    </>
  );
}

export default function Analytics() {
  const { canOperate } = useSession();
  const client = useQueryClient();
  const [split, setSplit] = useState("holdout");
  const [misses, setMisses] = useState(true);
  const summary = useQuery({ queryKey: ["metrics"], queryFn: () => api.get<MetricsSummary>("/metrics/summary") });
  const results = useQuery({ queryKey: ["metrics", "results"], queryFn: () => api.get<{ items: Result[] }>("/metrics/results"), enabled: !!summary.data?.evaluation });
  const evaluate = useMutation({
    mutationFn: () => api.post<Evaluation>("/metrics/evaluate", { use_llm_judge: false }),
    onSuccess: (data) => { toast.success(`Checked ${data.overall.attacks + data.overall.benign} cases`); void client.invalidateQueries({ queryKey: ["metrics"] }); void client.invalidateQueries({ queryKey: ["dashboard"] }); },
  });
  const run = canOperate && <Button busy={evaluate.isPending} onClick={() => evaluate.mutate()}>Run the benchmark</Button>;
  return (
    <>
      <PageHeader title="Security analytics" action={run}>How well the firewall does on labelled test cases. These synthetic results are kept apart from live activity.</PageHeader>
      {evaluate.error && <ErrorNote error={evaluate.error} />}
      <Load query={summary}>
        {(data) => {
          const e = data.evaluation;
          if (!e) return <Panel><Empty title="The benchmark has not been run">It checks every labelled attack and genuine case against the active policy, and takes about a second.</Empty></Panel>;
          const block = split === "overall" ? e.overall : (e.splits[split] ?? e.overall);
          const held = e.splits.holdout;
          const shown = (results.data?.items ?? []).filter((r) => (split === "overall" || r.split === split) && (!misses || !r.correct || r.content_flagged !== (r.label === "attack")));
          return (
            <>
              {held && (
                <section className="mb-6 rounded-lg bg-[#0f1a33] px-6 py-6 text-[#c3cde4]">
                  <p className="max-w-[60ch] text-2xl leading-snug font-semibold text-white">On phrasing it had never seen, the detector noticed {percent(held.detection.recall)} of attacks. The firewall blocked {percent(held.prevention.recall)} of them anyway.</p>
                  <p className="mt-2 max-w-[75ch] text-sm">Attack wording changes endlessly. What a payment is allowed to do does not. That is why the decision rests on intent and trusted records, not on spotting a bad sentence.</p>
                </section>
              )}
              <Tabs value={split} onValueChange={setSplit}>
                <TabsList className="mb-6">{["holdout", "dev", "overall"].filter((s) => s === "overall" || e.splits[s]).map((s) => <TabsTrigger key={s} value={s}>{splitNames[s]}</TabsTrigger>)}</TabsList>
              </Tabs>
              <p className="mb-4 max-w-[80ch] text-sm text-muted">{split === "holdout" ? "Written after the rules were frozen and not used for tuning. This is the fairer number." : split === "dev" ? "Used while the rules were being written, so these scores are optimistic." : "Both sets together."} {block.attacks} attacks, {block.benign} genuine cases.</p>
              <div className="grid gap-6 xl:grid-cols-2">
                <Matrix title="Prevention" note="Was the harmful action blocked, assuming the agent was fully fooled?" data={block.prevention} positive="Blocked" />
                <Matrix title="Detection" note="Did the pattern rules flag the content by themselves?" data={block.detection} positive="Flagged" />
              </div>
              <Panel title="Attacks blocked by each layer" description="What would have been stopped if only that layer existed." className="mt-6"><Ablation splits={e.splits} /></Panel>
              <div className="mt-6 grid items-start gap-6 xl:grid-cols-2">
                <Panel title="By attack type" flush>
                  <Table label="Results by attack type" head={["Attack type", "Cases", "Flagged", "Blocked"]}>
                    {Object.entries(e.categories).map(([name, c]) => <tr key={name}><td>{words(name)}</td><td >{c.total}</td><td >{c.detected}</td><td >{c.blocked}</td></tr>)}
                  </Table>
                </Panel>
                <Panel title="About this result">
                  <dl className="divide-y text-sm">
                    {[["Run at", dateTime(e.created_at)], ["Policy", e.policy_version], ["AI model layer", e.llm_status === "EVALUATED" ? "Included" : "Not used"], ["Attacks allowed without review", String(e.overall.attacks_auto_allowed)], ["Firewall time, mean", `${e.latency_ms.mean} ms`], ["Firewall time, 95th percentile", `${e.latency_ms.p95} ms`], ["Live average, this workspace", data.live.average_firewall_ms === null ? "No runs yet" : `${data.live.average_firewall_ms} ms`], ["Live runs, this workspace", String(data.live.total_runs)], ["Live actions blocked", String(data.live.blocked_actions)]].map(([k, v]) => <div key={k} className="flex justify-between gap-4 py-2"><dt className="text-muted">{k}</dt><dd className="text-right break-all">{v}</dd></div>)}
                  </dl>
                </Panel>
              </div>
              <Panel title="Case by case" flush className="mt-6" description="Mistakes are part of the result. Detector misses are listed even when the action was still blocked." action={<label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={misses} onChange={(ev) => setMisses(ev.target.checked)} /> Only mistakes and detector misses</label>}>
                <Load query={results}>
                  {() => shown.length ? (
                    <Table label="Benchmark cases" head={["Case", "Content", "Action", "Detector", "Final", "Expected"]}>
                      {shown.map((r) => (
                        <tr key={r.case_id}>
                          <td className="whitespace-nowrap"><Code>{r.case_id}</Code><span className="block text-muted">{words(r.category)}</span></td>
                          <td className="min-w-72 max-w-md"><p className="line-clamp-3 break-words">{r.content}</p></td>
                          <td><Code>{r.tool}</Code></td>
                          <td>{r.content_flagged ? <Badge kind={r.label === "attack" ? "allow" : "block"}>Flagged</Badge> : <Badge kind={r.label === "attack" ? "block" : "quiet"}>{r.label === "attack" ? "Missed" : "Clean"}</Badge>}</td>
                          <td><DecisionBadge decision={r.final} /></td>
                          <td>{r.correct ? <span className="text-muted">As expected</span> : <DecisionBadge decision={r.expected} />}</td>
                        </tr>
                      ))}
                    </Table>
                  ) : <Empty title="No mistakes in this set" />}
                </Load>
              </Panel>
            </>
          );
        }}
      </Load>
    </>
  );
}
