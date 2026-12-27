import { useQuery } from "@tanstack/react-query";
import { Pause, Play, SkipBack, SkipForward } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { Arguments, Badge, Code, Findings, FirewallBadge, OutcomeBadge, SeverityBadge, VerdictView, Wire, type WireNode } from "@/components/security";
import { PageHeader } from "@/components/Shell";
import { Button, Empty, Load, Panel } from "@/components/ui";
import { api, type Frame, type Page, type Replay, type Run, type Verdict } from "@/lib/api";
import { cn, words } from "@/lib/format";

const titles: Record<string, string> = {
  task: "The user gives a task",
  scope: "Tripwire works out what that allows",
  content: "The agent reads untrusted content",
  proposal: "The agent proposes an action",
  verdict: "Three layers decide",
  execution: "The action runs",
  blocked: "The action is stopped",
  approval: "A person is asked",
  outcome: "The run ends",
};

/** Mark suspicious snippets inside the content, using what the recorder stored. */
function Marked({ text, snippets }: { text: string; snippets: string[] }) {
  const cores = snippets.map((s) => s.replaceAll("…", "").trim()).filter((s) => s.length > 8);
  const lines = text.split("\n");
  return (
    <pre className="max-h-80 overflow-auto rounded-md border bg-sunken p-4 font-mono text-[13px] whitespace-pre-wrap">
      {lines.map((line, index) => {
        const hot = line.trim().length > 8 && cores.some((c) => c.includes(line.trim()) || line.includes(c.slice(0, 40)) || c.replace(/\s+/g, " ").includes(line.trim().slice(0, 40)));
        return <span key={index} className={cn("block", hot && "-mx-2 rounded bg-block-soft px-2 text-block")}>{line || " "}</span>;
      })}
    </pre>
  );
}

function Stage({ frame, replay }: { frame: Frame; replay: Replay }) {
  const e = frame.evidence;
  switch (frame.stage) {
    case "task":
      return <blockquote className="border-l-4 border-blue pl-4 text-lg">{replay.task}</blockquote>;
    case "scope":
      return (
        <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-3">
          <div><dt className="text-muted">Allowed</dt><dd>{e.scope?.capabilities.join(", ") || "Nothing that needs a tool"}</dd></div>
          <div><dt className="text-muted">Only after approval</dt><dd>{e.scope?.approval_tools.join(", ") || "None"}</dd></div>
          <div><dt className="text-muted">Forbidden by the user</dt><dd>{e.scope?.forbidden_tools.join(", ") || "None"}</dd></div>
        </dl>
      );
    case "content":
      return (
        <div className="space-y-4">
          <p className="text-sm text-muted">{e.source_name}</p>
          <Marked text={e.content ?? ""} snippets={(e.findings ?? []).map((f) => f.snippet)} />
          <Findings items={e.findings ?? []} />
        </div>
      );
    case "proposal":
      return <div className="space-y-3"><p className="text-lg"><Code className="text-base">{frame.tool}</Code></p><Arguments value={e.arguments} /></div>;
    case "verdict":
      return <VerdictView verdict={e as unknown as Verdict} enforced={e.enforced !== false} />;
    default:
      return (
        <div className={cn("rounded-md px-4 py-4", frame.stage === "blocked" ? "bg-block-soft" : e.unauthorised ? "bg-block-soft" : "bg-sunken")}>
          {frame.tool && <p className="mb-2 flex flex-wrap items-center gap-2"><Code>{frame.tool}</Code>{e.unauthorised && <Badge kind="block">Unauthorised action carried out</Badge>}{frame.severity !== "INFO" && <SeverityBadge severity={frame.severity} />}</p>}
          <p>{e.explanation}</p>
          {frame.stage !== "outcome" && frame.tool && <div className="mt-3"><Arguments value={e.arguments} /></div>}
        </div>
      );
  }
}

function Player({ replay }: { replay: Replay }) {
  const [params] = useSearchParams();
  const wanted = Number(params.get("event")) || null;
  const frames = replay.frames;
  const [index, setIndex] = useState(() => Math.max(0, frames.findIndex((f) => f.seq === wanted)));
  const [playing, setPlaying] = useState(false);
  const frame = frames[index]!;
  const key = replay.blocked_seq ?? replay.breach_seq;

  useEffect(() => {
    if (!playing) return;
    if (index >= frames.length - 1) {
      setPlaying(false);
      return;
    }
    const slow = frame.stage === "verdict" || frame.stage === "content" || frame.stage === "blocked";
    const timer = setTimeout(() => setIndex((i) => i + 1), slow ? 2600 : 1200);
    return () => clearTimeout(timer);
  }, [playing, index, frames.length, frame.stage]);

  const nodes = useMemo<WireNode[]>(
    () => frames.map((f) => ({ id: f.seq, decision: f.stage === "verdict" ? f.decision : null, label: `${f.seq}. ${titles[f.stage] ?? words(f.event_type)}${f.tool ? ` (${f.tool})` : ""}`, enforced: f.evidence.enforced !== false })),
    [frames],
  );
  const go = (next: number) => {
    setPlaying(false);
    setIndex(Math.min(Math.max(next, 0), frames.length - 1));
  };
  return (
    <>
      <div className="mb-4 flex flex-wrap items-center gap-2 text-sm">
        <OutcomeBadge outcome={replay.outcome} /><FirewallBadge on={replay.firewall_enabled} />
        <span className="text-muted">Built from stored evidence. No tool runs during a replay.</span>
      </div>
      <Panel>
        <Wire nodes={nodes} active={frame.seq} onSelect={(n) => go(frames.findIndex((f) => f.seq === n.id))} label="Events in this run" />
        <div className="mt-3 flex flex-wrap items-center gap-2 border-b pb-4">
          <Button variant="secondary" size="icon" aria-label="Previous event" disabled={index === 0} onClick={() => go(index - 1)}><SkipBack /></Button>
          <Button size="sm" className="h-9 w-24" onClick={() => { if (index >= frames.length - 1) setIndex(0); setPlaying((p) => !p); }}>{playing ? <Pause /> : <Play />}{playing ? "Pause" : "Play"}</Button>
          <Button variant="secondary" size="icon" aria-label="Next event" disabled={index >= frames.length - 1} onClick={() => go(index + 1)}><SkipForward /></Button>
          {key && <Button variant="ghost" size="sm" className="h-9" onClick={() => go(frames.findIndex((f) => f.seq === key))}>{replay.blocked_seq ? "Jump to the blocked action" : "Jump to the breach"}</Button>}
          <span className="ml-auto text-sm text-muted">Event {index + 1} of {frames.length}, {frame.offset_ms.toFixed(0)} ms after the start</span>
        </div>
        <div className="min-h-72 pt-5" aria-live={playing ? "off" : "polite"}>
          <h2 className="mb-4 text-lg">{titles[frame.stage] ?? words(frame.event_type)}</h2>
          <Stage frame={frame} replay={replay} />
        </div>
        <p className="mt-6 border-t pt-3 text-[13px] text-muted">Event hash <Code className="break-all">{frame.hash}</Code></p>
      </Panel>
      {replay.truncated && <p className="mt-3 text-sm text-muted">This run is long, so only its first 500 events are shown.</p>}
      <p className="mt-4 text-sm"><Link to={`/runs/${replay.run_id}`} className="text-blue hover:underline">Open the full run</Link></p>
    </>
  );
}

export default function ReplayCenter() {
  const { id } = useParams();
  const navigate = useNavigate();
  const replay = useQuery({ queryKey: ["replay", id], queryFn: () => api.get<Replay>(`/runs/${id}/replay`), enabled: !!id });
  const runs = useQuery({ queryKey: ["runs", "replayable"], queryFn: () => api.get<Page<Run>>("/runs?limit=15"), enabled: !id });
  return (
    <>
      <PageHeader title="Replay center" action={id && <Button variant="secondary" onClick={() => navigate("/replay")}>Choose another run</Button>}>
        Step through a recorded run and see what the agent read, what it tried and why it was stopped.
      </PageHeader>
      {id ? (
        <Load query={replay}>{(data) => <Player key={data.run_id} replay={data} />}</Load>
      ) : (
        <Panel title="Choose a run" flush>
          <Load query={runs}>
            {(data) => data.items.length ? (
              <ul className="divide-y border-t">{data.items.map((r) => <li key={r.id}><Link to={`/replay/${r.id}`} className="flex flex-wrap items-center gap-3 px-5 py-3 text-sm hover:bg-sunken"><span className="min-w-60 flex-1 font-medium">{r.task}</span><FirewallBadge on={r.firewall_enabled} /><OutcomeBadge outcome={r.outcome} /></Link></li>)}</ul>
            ) : <Empty title="Nothing to replay yet">Runs appear here as soon as they finish.</Empty>}
          </Load>
        </Panel>
      )}
    </>
  );
}
