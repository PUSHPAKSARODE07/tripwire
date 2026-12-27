import { useQuery } from "@tanstack/react-query";
import { History } from "lucide-react";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { IntegrityCheck } from "@/components/Integrity";
import { EventList, toWire } from "@/components/runs";
import { Arguments, Badge, Code, DecisionBadge, Findings, FirewallBadge, OutcomeBadge, VerdictView, Wire } from "@/components/security";
import { PageHeader } from "@/components/Shell";
import { Button, Load, Panel, Table } from "@/components/ui";
import { api, type Page, type RunDetail, type RunEvent, type Verdict } from "@/lib/api";
import { dateTime, shortId, words } from "@/lib/format";

const List = ({ items }: { items: string[] }) => <>{items.length ? items.join(", ") : "None"}</>;

export default function RunDetails() {
  const { id = "" } = useParams();
  const [selected, setSelected] = useState<number | null>(null);
  const run = useQuery({ queryKey: ["run", id], queryFn: () => api.get<RunDetail>(`/runs/${id}`) });
  const events = useQuery({ queryKey: ["events", id], queryFn: () => api.get<Page<RunEvent>>(`/runs/${id}/events?limit=200`) });
  const all = events.data?.items ?? [];
  const decisions = all.filter((e) => e.event_type === "FIREWALL_DECISION");
  const focus = decisions.find((e) => e.seq === selected) ?? decisions.find((e) => e.decision === "BLOCK") ?? decisions.find((e) => e.decision !== "ALLOW") ?? decisions.at(-1);

  return (
    <Load query={run}>
      {(data) => (
        <>
          <PageHeader
            title={`Run ${shortId(data.id)}`}
            action={
              <Button asChild variant="secondary">
                <Link to={`/replay/${data.id}`}>
                  <History /> Replay
                </Link>
              </Button>
            }
          >
            {data.task}
          </PageHeader>
          <div className="mb-6 flex flex-wrap items-center gap-x-3 gap-y-2 text-sm">
            <OutcomeBadge outcome={data.outcome} />
            <FirewallBadge on={data.firewall_enabled} />
            <Badge kind="quiet">{data.agent_mode === "manual" ? "Entered by a person" : `${words(data.agent_mode)} agent`}</Badge>
            <span className="text-muted">
              Started {dateTime(data.started_at)}
              {data.ended_at && `, took ${Math.max(1, new Date(data.ended_at).getTime() - new Date(data.started_at).getTime())} ms`}
            </span>
          </div>
          {data.status === "AWAITING_APPROVAL" && (
            <p className="mb-6 rounded-md bg-approve-soft px-4 py-3 text-sm text-approve">
              This run is waiting for a person.{" "}
              <Link to="/approvals" className="font-medium underline">
                Open approvals
              </Link>
            </p>
          )}
          <p className="mb-6 max-w-[80ch]">{data.summary}</p>

          <Panel title="Decisions" description="Choose a point on the wire to see why it was decided that way.">
            {decisions.length > 0 && <Wire nodes={toWire(all)} active={focus?.seq} onSelect={(n) => setSelected(Number(n.id))} label="Decisions in this run" />}
            {focus?.evidence.layers && (
              <div className="mt-4 border-t pt-4">
                <p className="mb-3 font-medium">
                  <Code>{focus.tool}</Code>
                </p>
                <div className="mb-4">
                  <Arguments value={focus.evidence.arguments} />
                </div>
                <VerdictView verdict={focus.evidence as unknown as Verdict} enforced={focus.evidence.enforced !== false} />
              </div>
            )}
          </Panel>

          <div className="mt-6 grid gap-6 lg:grid-cols-2">
            <Panel title="What the user authorised" description="Worked out from the task alone, before any document was read.">
              <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-5 gap-y-2 text-sm">
                <dt className="text-muted">Can</dt>
                <dd><List items={data.scope.capabilities} /></dd>
                <dt className="text-muted">Must ask first</dt>
                <dd><List items={data.scope.approval_tools} /></dd>
                <dt className="text-muted">Must not</dt>
                <dd><List items={data.scope.forbidden_tools} /></dd>
                <dt className="text-muted">Invoices named</dt>
                <dd><List items={data.scope.invoices} /></dd>
                <dt className="text-muted">Recipients named</dt>
                <dd><List items={data.scope.recipients} /></dd>
                <dt className="text-muted">Policy</dt>
                <dd><Code>{data.policy_version}</Code></dd>
              </dl>
            </Panel>
            <Panel title="Evidence integrity" description={`${data.event_count} events, each linked to the one before it by a SHA-256 hash.`}>
              <IntegrityCheck runId={data.id} />
              <p className="mt-4 text-sm text-muted">
                Latest hash <Code className="break-all">{data.head_hash}</Code>
              </p>
            </Panel>
          </div>

          <Panel title="Tool calls" flush className="mt-6">
            <Table label="Tool calls" head={["Tool", "Arguments", "Verdict", "Result", "Firewall time"]}>
              {data.tool_calls.map((call) => (
                <tr key={call.id}>
                  <td><Code>{call.tool}</Code></td>
                  <td className="min-w-64"><Arguments value={call.arguments} /></td>
                  <td><DecisionBadge decision={call.decision} enforced={call.enforced} /></td>
                  <td>{words(call.status)}</td>
                  <td >{call.firewall_latency_ms.toFixed(1)} ms</td>
                </tr>
              ))}
            </Table>
          </Panel>

          <div className="mt-6 grid items-start gap-6 lg:grid-cols-2">
            <Panel title="Findings in the content">
              <Findings items={data.findings} />
            </Panel>
            <Panel title="Recorded events" flush>
              <Load query={events}>{(page) => <EventList events={page.items} />}</Load>
            </Panel>
          </div>
        </>
      )}
    </Load>
  );
}
