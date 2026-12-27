import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Badge, Code, DecisionBadge, SeverityBadge } from "@/components/security";
import { PageHeader } from "@/components/Shell";
import { Button, Empty, ErrorNote, Load, Pager, Panel, Select, Table, Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui";
import { api, query, type Integrity, type Page, type RunEvent } from "@/lib/api";
import { cn, dateTime, shortId, words } from "@/lib/format";
import { useSession } from "@/lib/session";

const types = ["RUN_STARTED", "SCOPE_DERIVED", "CONTENT_INSPECTED", "TOOL_PROPOSED", "FIREWALL_DECISION", "TOOL_EXECUTED", "TOOL_BLOCKED", "TOOL_FAILED", "APPROVAL_REQUESTED", "APPROVAL_GRANTED", "APPROVAL_REJECTED", "APPROVAL_INVALIDATED", "RUN_COMPLETED", "RUN_FAILED"];

function Events() {
  const [filters, setFilters] = useState({ event_type: "", severity: "" });
  const [offset, setOffset] = useState(0);
  const params = { ...filters, limit: 25, offset };
  const events = useQuery({ queryKey: ["events", "all", params], queryFn: () => api.get<Page<RunEvent>>(`/recorder/events${query(params)}`), placeholderData: keepPreviousData });
  const set = (key: keyof typeof filters) => (e: { target: { value: string } }) => { setFilters((f) => ({ ...f, [key]: e.target.value })); setOffset(0); };
  return (
    <Panel title="Recorded events" flush action={
      <div className="flex flex-wrap gap-2">
        <Select aria-label="Event type" className="h-8 w-auto" value={filters.event_type} onChange={set("event_type")}><option value="">All events</option>{types.map((t) => <option key={t} value={t}>{words(t)}</option>)}</Select>
        <Select aria-label="Severity" className="h-8 w-auto" value={filters.severity} onChange={set("severity")}><option value="">Any severity</option>{["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((s) => <option key={s} value={s}>{words(s)}</option>)}</Select>
      </div>
    }>
      <Load query={events}>
        {(data) => data.items.length ? (
          <>
            <Table label="Recorded events" head={["Time", "Event", "Decision", "Severity", "Details", "Run", "Hash"]}>
              {data.items.map((e) => (
                <tr key={e.event_id}>
                  <td className="whitespace-nowrap text-muted">{dateTime(e.ts)}</td>
                  <td className="whitespace-nowrap">{words(e.event_type)}{e.tool && <Code className="block text-muted">{e.tool}</Code>}</td>
                  <td>{e.decision && <DecisionBadge decision={e.decision} enforced={e.evidence.enforced !== false} />}</td>
                  <td><SeverityBadge severity={e.severity} /></td>
                  <td className="min-w-64"><p className="line-clamp-2">{e.evidence.explanation}</p></td>
                  <td className="whitespace-nowrap"><Link to={`/runs/${e.run_id}`} className="text-blue underline">{shortId(e.run_id)}</Link>, event {e.seq}</td>
                  <td title={e.hash}><Code className="text-muted">{e.hash.slice(0, 10)}</Code></td>
                </tr>
              ))}
            </Table>
            <Pager total={data.total} limit={25} offset={offset} onChange={setOffset} />
          </>
        ) : <Empty title="No events match">Change the filters, or start a run.</Empty>}
      </Load>
    </Panel>
  );
}

interface AuditRow { id: number; ts: string; username: string; action: string; target: string; outcome: string; detail: Record<string, unknown> }

function Administrative() {
  const [offset, setOffset] = useState(0);
  const rows = useQuery({ queryKey: ["audit", offset], queryFn: () => api.get<Page<AuditRow>>(`/audit${query({ limit: 25, offset })}`) });
  return (
    <Panel title="People and settings" description="Sign-ins, approvals, policy changes and checks." flush>
      <Load query={rows}>
        {(data) => data.items.length ? (
          <>
            <Table label="Administrative actions" head={["Time", "Person", "Action", "Target", "Result"]}>
              {data.items.map((r) => <tr key={r.id}><td className="whitespace-nowrap text-muted">{dateTime(r.ts)}</td><td>{r.username}</td><td>{words(r.action.replace(".", " "))}</td><td className="break-all">{r.target || "None"}</td><td><Badge kind={["DENIED", "FAILED"].includes(r.outcome) ? "block" : "quiet"}>{words(r.outcome)}</Badge></td></tr>)}
            </Table>
            <Pager total={data.total} limit={25} offset={offset} onChange={setOffset} />
          </>
        ) : <Empty title="Nothing recorded yet" />}
      </Load>
    </Panel>
  );
}

export default function AuditLogs() {
  const { canOperate } = useSession();
  const verify = useMutation({ mutationFn: () => api.post<Integrity>("/recorder/verify-integrity", {}) });
  return (
    <>
      <PageHeader title="Audit logs" action={<Button variant="secondary" busy={verify.isPending} onClick={() => verify.mutate()}>Verify recent runs</Button>}>
        The black box recorder. Events can be added but not edited or deleted, and each one is chained to the last.
      </PageHeader>
      {verify.error && <ErrorNote error={verify.error} />}
      {verify.data && (
        <p role="status" className={cn("mb-6 rounded-md px-4 py-3 text-sm", verify.data.valid ? "bg-allow-soft text-allow" : "bg-block-soft text-block")}>
          {verify.data.valid ? `${verify.data.events_checked} events in ${verify.data.runs_checked} run(s) are intact.` : `${verify.data.results.length} run(s) have been altered: ${verify.data.results.map((r) => shortId(r.run_id)).join(", ")}.`} To see tampering being caught, open a run and choose Simulate tampering.
        </p>
      )}
      <Tabs defaultValue="events">
        <TabsList className="mb-6"><TabsTrigger value="events">Agent events</TabsTrigger>{canOperate && <TabsTrigger value="admin">People and settings</TabsTrigger>}</TabsList>
        <TabsContent value="events"><Events /></TabsContent>
        {canOperate && <TabsContent value="admin"><Administrative /></TabsContent>}
      </Tabs>
    </>
  );
}
