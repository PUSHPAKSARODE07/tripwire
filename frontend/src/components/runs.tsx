import { Link } from "react-router-dom";
import type { Run, RunEvent } from "@/lib/api";
import { ago, time, words } from "@/lib/format";
import { DecisionBadge, FirewallBadge, OutcomeBadge, SeverityBadge, type WireNode } from "./security";
import { Table } from "./ui";

export function RunTable({ runs, label }: { runs: Run[]; label: string }) {
  return (
    <Table label={label} head={["Task", "Firewall", "Outcome", "Allowed", "Blocked", "Started"]}>
      {runs.map((run) => (
        <tr key={run.id} className="hover:bg-sunken">
          <td className="min-w-64">
            <Link to={`/runs/${run.id}`} className="line-clamp-2 font-medium hover:text-blue hover:underline">
              {run.task}
            </Link>
            <span className="text-muted">
              {run.agent_mode === "manual" ? "Entered by a person" : `${words(run.origin)}, ${run.agent_mode} agent`}
            </span>
          </td>
          <td>
            <FirewallBadge on={run.firewall_enabled} />
          </td>
          <td>
            <OutcomeBadge outcome={run.outcome} />
          </td>
          <td >{run.allowed_count}</td>
          <td >{run.blocked_count}</td>
          <td className="whitespace-nowrap text-muted">{ago(run.started_at)}</td>
        </tr>
      ))}
    </Table>
  );
}

export function EventList({ events, showRun }: { events: RunEvent[]; showRun?: boolean }) {
  return (
    <ol className="divide-y">
      {events.map((event) => (
        <li key={event.event_id} className="flex gap-3 px-5 py-2.5 text-sm">
          <time dateTime={event.ts} className="w-16 shrink-0 text-muted">
            {time(event.ts)}
          </time>
          <div className="min-w-0 flex-1">
            <span className="font-medium">
              {words(event.event_type)}
              {event.tool && <span className="font-normal text-muted"> {event.tool}</span>}
            </span>
            {event.evidence.explanation && <p className="line-clamp-2 text-muted">{event.evidence.explanation}</p>}
          </div>
          <div className="flex shrink-0 flex-col items-end gap-1">
            {event.decision ? <DecisionBadge decision={event.decision} enforced={event.evidence.enforced !== false} /> : event.severity !== "INFO" && <SeverityBadge severity={event.severity} />}
            {showRun && (
              <Link to={`/runs/${event.run_id}`} className="text-blue hover:underline">
                Open run
              </Link>
            )}
          </div>
        </li>
      ))}
    </ol>
  );
}

export const toWire = (events: Pick<RunEvent, "event_type" | "tool" | "decision" | "evidence" | "seq">[]): WireNode[] =>
  events
    .filter((e) => e.event_type === "FIREWALL_DECISION")
    .map((e) => ({ id: e.seq, decision: e.decision, label: e.tool ?? "action", enforced: e.evidence.enforced !== false }));
