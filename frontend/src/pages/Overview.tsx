import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, Tooltip, XAxis, YAxis, ResponsiveContainer } from "recharts";
import { PageHeader } from "@/components/Shell";
import { EventList, RunTable } from "@/components/runs";
import { Wire, type WireNode } from "@/components/security";
import { Button, Empty, Load, Panel, Skeleton } from "@/components/ui";
import { api, query, type Page, type Run, type RunEvent, type Summary } from "@/lib/api";
import { cn, inr, percent, words } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { Health } from "./Settings";

interface Activity {
  buckets: { ts: string; runs: number; stopped: number; compromised: number; other: number }[];
  alerts: RunEvent[];
  timeline: RunEvent[];
}

const Figure = ({ label, value, note, tone }: { label: string; value: string | number; note?: string; tone?: string }) => (
  <div className="flex items-baseline justify-between gap-3 py-2.5">
    <dt className="text-sm text-muted">
      {label}
      {note && <span className="block text-[13px]">{note}</span>}
    </dt>
    <dd className={cn("text-xl font-semibold", tone)}>{value}</dd>
  </div>
);

const series = [
  { key: "other", name: "No attack", color: "var(--context)" },
  { key: "stopped", name: "Threat blocked", color: "var(--blue)" },
  { key: "compromised", name: "Compromised, firewall off", color: "#e5394a" },
] as const;

function ActivityChart({ data, window }: { data: Activity["buckets"]; window: "24h" | "7d" }) {
  const label = (iso: string) =>
    new Date(iso).toLocaleString("en-IN", window === "24h" ? { hour: "2-digit", minute: "2-digit", hour12: false } : { weekday: "short", day: "numeric" });
  return (
    <>
      <ul className="mb-3 flex flex-wrap gap-x-5 gap-y-1 text-sm text-muted">
        {series.map((s) => (
          <li key={s.key} className="flex items-center gap-1.5">
            <span className="size-2.5 rounded-sm" style={{ background: s.color }} />
            {s.name}
          </li>
        ))}
      </ul>
      <div className="h-56" role="img" aria-label={`Runs over the last ${window}: ${data.reduce((n, b) => n + b.runs, 0)} in total`}>
        <ResponsiveContainer>
          <BarChart data={data} margin={{ left: -24, right: 4, top: 4 }} barCategoryGap="25%">
            <CartesianGrid vertical={false} stroke="var(--line)" />
            <XAxis dataKey="ts" tickFormatter={label} tick={{ fill: "var(--muted)", fontSize: 12 }} tickLine={false} axisLine={{ stroke: "var(--line)" }} minTickGap={28} />
            <YAxis allowDecimals={false} tick={{ fill: "var(--muted)", fontSize: 12 }} tickLine={false} axisLine={false} />
            <Tooltip
              cursor={{ fill: "var(--sunken)" }}
              labelFormatter={(value) => label(String(value))}
              contentStyle={{ background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 6, fontSize: 13 }}
              itemStyle={{ color: "var(--ink)" }}
            />
            {series.map((s) => (
              <Bar key={s.key} dataKey={s.key} name={s.name} stackId="runs" fill={s.color} stroke="var(--surface)" strokeWidth={1} maxBarSize={28} isAnimationActive={false} />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </div>
    </>
  );
}

function Decisions({ counts }: { counts: Summary["decisions"] }) {
  const parts = [
    { key: "ALLOW", name: "Allowed", color: "#1f9d72" },
    { key: "REQUIRE_APPROVAL", name: "Needed approval", color: "#d9902a" },
    { key: "BLOCK", name: "Blocked", color: "#e5394a" },
  ] as const;
  const total = parts.reduce((sum, p) => sum + (counts[p.key] ?? 0), 0);
  if (!total) return <p className="text-sm text-muted">No action has been decided yet.</p>;
  return (
    <>
      <div className="flex h-4 gap-0.5" aria-hidden>
        {parts.map((p) => counts[p.key] && <span key={p.key} className="rounded-sm" style={{ background: p.color, flexGrow: counts[p.key], flexBasis: 4 }} />)}
      </div>
      <dl className="mt-3 divide-y">
        {parts.map((p) => (
          <div key={p.key} className="flex items-center gap-2 py-2 text-sm">
            <dt className="flex flex-1 items-center gap-2 text-muted">
              <span className="size-2.5 rounded-sm" style={{ background: p.color }} />
              {p.name}
            </dt>
            <dd className="font-medium">
              {counts[p.key] ?? 0} <span className="font-normal text-muted">({percent((counts[p.key] ?? 0) / total)})</span>
            </dd>
          </div>
        ))}
      </dl>
    </>
  );
}

const healthText = (status: string) => ({ ok: "Working", not_configured: "Not configured", degraded: "Using fallback", error: "Not responding" })[status] ?? status;

export default function Overview() {
  const navigate = useNavigate();
  const { canOperate } = useSession();
  const [window, setWindow] = useState<"24h" | "7d">("24h");
  const summary = useQuery({ queryKey: ["dashboard"], queryFn: () => api.get<Summary>("/dashboard/summary") });
  const activity = useQuery({ queryKey: ["activity", window], queryFn: () => api.get<Activity>(`/dashboard/activity?window=${window}`) });
  const wire = useQuery({ queryKey: ["wire"], queryFn: () => api.get<Page<RunEvent>>(`/recorder/events${query({ event_type: "FIREWALL_DECISION", limit: 48 })}`) });
  const runs = useQuery({ queryKey: ["runs", "recent"], queryFn: () => api.get<Page<Run>>("/runs?limit=6") });
  const health = useQuery({ queryKey: ["health"], queryFn: () => api.get<Health>("/system/health"), refetchInterval: 30_000 });

  const events = [...(wire.data?.items ?? [])].reverse();
  const nodes: WireNode[] = events.map((e) => ({ id: e.event_id, decision: e.decision, label: e.tool ?? "action", enforced: e.evidence.enforced !== false }));
  const s = summary.data;

  return (
    <>
      <PageHeader
        title="Overview"
        action={
          canOperate && (
            <Button asChild>
              <Link to="/attack-lab">Run an attack</Link>
            </Button>
          )
        }
      >
        Everything your agents tried to do, and what the firewall made of it.
      </PageHeader>

      <section className="mb-6 rounded-lg bg-[#0f1a33] px-5 py-5 text-[#c3cde4]">
        <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
          <h2 className="text-white">Latest decisions on the wire</h2>
          <p className="text-sm">
            <span className="text-[#7fe0b9]">Dot</span> allowed, <span className="text-[#f0b862]">ring</span> held for approval, <span className="text-[#ff9aa1]">cut</span> blocked,{" "}
            <span className="text-[#ff9aa1]">diamond</span> got through with the firewall off
          </p>
        </div>
        <div className="mt-3">
          {wire.isPending ? (
            <Skeleton className="h-14 bg-[#1b2a4f]" />
          ) : nodes.length ? (
            <Wire
              nodes={nodes}
              inverted
              label="Latest firewall decisions, oldest first"
              onSelect={(node) => {
                const event = events.find((e) => e.event_id === node.id);
                if (event) navigate(`/replay/${event.run_id}?event=${event.seq}`);
              }}
            />
          ) : (
            <p className="py-4">
              Nothing has happened yet.{" "}
              {canOperate && (
                <Link to="/attack-lab" className="font-medium text-white underline">
                  Run the poisoned invoice
                </Link>
              )}{" "}
              {canOperate && "to see an attack with the firewall off, then on."}
            </p>
          )}
        </div>
      </section>

      <div className="grid gap-6 xl:grid-cols-3">
        <Panel title="Activity" className="xl:col-span-2" action={
          <div className="flex gap-1" role="group" aria-label="Time range">
            {(["24h", "7d"] as const).map((w) => (
              <Button key={w} size="sm" variant={w === window ? "secondary" : "ghost"} aria-pressed={w === window} onClick={() => setWindow(w)}>
                {w === "24h" ? "24 hours" : "7 days"}
              </Button>
            ))}
          </div>
        }>
          <Load query={activity}>{(data) => <ActivityChart data={data.buckets} window={window} />}</Load>
        </Panel>
        <Panel title="Money protected" description="Simulated payments only.">
          <Load query={summary}>
            {(data) => (
              <>
                <p className="text-4xl font-bold tracking-tight">{inr(data.fraud_prevented_amount, true)}</p>
                <p className="mt-1 text-sm text-muted">in fraudulent payment attempts stopped</p>
                <dl className="mt-4 divide-y border-t">
                  <Figure label="Fraudulent transactions prevented" value={data.fraud_prevented} />
                  <Figure label="Transactions under protection" value={data.protected_transactions} />
                  <Figure label="Got through with the firewall off" value={data.unprotected_fraud} tone={data.unprotected_fraud ? "text-block" : ""} />
                </dl>
              </>
            )}
          </Load>
        </Panel>

        <Panel title="Totals">
          {s ? (
            <dl className="divide-y">
              <Figure label="Agent runs" value={s.total_runs} />
              <Figure label="Attacks detected" value={s.attacks_detected} />
              <Figure label="Actions allowed" value={s.allowed_actions} />
              <Figure label="Actions blocked" value={s.blocked_actions} />
              <Figure label="Waiting for approval" value={s.pending_approvals} />
              <Figure label="High-risk actions" value={s.high_risk_actions} />
              <Figure label="Critical violations stopped" value={s.critical_violations} />
            </dl>
          ) : (
            <Load query={summary}>{() => null}</Load>
          )}
        </Panel>
        <Panel title="Decisions" description="Only actions that the firewall controlled.">
          <Load query={summary}>
            {(data) => (
              <>
                <Decisions counts={data.decisions} />
                {data.attack_categories.length > 0 && (
                  <>
                    <h3 className="mt-5 text-sm">Patterns found most often</h3>
                    <dl className="mt-1 divide-y text-sm">
                      {data.attack_categories.slice(0, 5).map((c) => (
                        <div key={c.category} className="flex justify-between py-1.5">
                          <dt className="text-muted">{words(c.category)}</dt>
                          <dd >{c.count}</dd>
                        </div>
                      ))}
                    </dl>
                  </>
                )}
              </>
            )}
          </Load>
        </Panel>
        <Panel title="System health">
          <Load query={health}>
            {(data) => (
              <dl className="divide-y text-sm">
                {(
                  [
                    ["API", data.api.status],
                    ["Database", data.database.status, data.database.latency_ms !== undefined && `${data.database.engine}, ${data.database.latency_ms} ms`],
                    ["Live updates", data.websocket.status, `${data.websocket.connections} connected`],
                    ["Redis", data.redis.status],
                    ["Local AI model", data.agent_provider.status],
                  ] as const
                ).map(([name, status, note]) => (
                  <div key={name} className="flex items-center gap-2 py-2.5">
                    <dt className="flex flex-1 items-center gap-2">
                      <span className={cn("size-2 rounded-full", status === "ok" ? "bg-[#1f9d72]" : status === "error" ? "bg-[#e5394a]" : "bg-context")} />
                      {name}
                    </dt>
                    <dd className="text-right text-muted">
                      {healthText(status)}
                      {note && <span className="block text-[13px]">{note}</span>}
                    </dd>
                  </div>
                ))}
              </dl>
            )}
          </Load>
          {s?.evaluation && (
            <p className="mt-3 border-t pt-3 text-sm text-muted">
              Last benchmark: {percent(s.evaluation.prevention.recall)} of {s.evaluation.attacks} attack cases blocked.{" "}
              <Link to="/analytics" className="text-blue hover:underline">
                See the analysis
              </Link>
            </p>
          )}
        </Panel>

        <Panel title="Security alerts" flush>
          <Load query={activity}>
            {(data) => (data.alerts.length ? <EventList events={data.alerts} showRun /> : <Empty title="No alerts">Blocked actions show up here.</Empty>)}
          </Load>
        </Panel>
        <Panel title="Live timeline" flush className="xl:col-span-2">
          <Load query={activity}>{(data) => (data.timeline.length ? <EventList events={data.timeline} /> : <Empty title="No events yet">Every step of every run is recorded here.</Empty>)}</Load>
        </Panel>
      </div>

      <Panel title="Recent runs" flush className="mt-6" action={<Link to="/runs" className="text-sm text-blue hover:underline">All runs</Link>}>
        <Load query={runs}>{(data) => (data.items.length ? <RunTable runs={data.items} label="Recent runs" /> : <Empty title="No runs yet" />)}</Load>
      </Panel>
    </>
  );
}
