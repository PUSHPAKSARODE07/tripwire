import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { toast } from "sonner";
import { Arguments, Badge, Code, SeverityBadge, VerdictView } from "@/components/security";
import { PageHeader } from "@/components/Shell";
import { Button, Empty, ErrorNote, Field, Input, Load, Pager, Panel, Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui";
import { api, query, type Approval, type Page } from "@/lib/api";
import { ago, dateTime, inr, words } from "@/lib/format";
import { useSession } from "@/lib/session";

function Request({ item }: { item: Approval }) {
  const { other, switchIdentity, canOperate } = useSession();
  const client = useQueryClient();
  const [note, setNote] = useState("");
  const decide = useMutation({
    mutationFn: (action: "approve" | "reject") => api.post<Approval>(`/approvals/${item.id}/${action}`, { note }),
    onSuccess: (result) => {
      if (result.status === "APPROVED") toast.success("Approved. The action passed its checks again and ran in the simulator.");
      else if (result.status === "REJECTED") toast.success("Rejected. Nothing was executed.");
      else toast.error("Not executed: the check before execution failed.");
      void client.invalidateQueries();
    },
    onError: () => void client.invalidateQueries({ queryKey: ["approvals"] }),
  });
  const amount = item.arguments.amount;
  return (
    <Panel
      title={item.tool === "execute_payment" && amount ? `Pay ${inr(String(amount))} for ${item.arguments.invoice_number}` : words(item.tool)}
      description={`Asked by ${item.requested_by_name}, ${ago(item.created_at)}`}
      action={item.status === "PENDING" ? <SeverityBadge severity={item.severity} /> : <Badge kind={item.status === "APPROVED" ? "allow" : "quiet"}>{words(item.status)}</Badge>}
    >
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="space-y-4">
          <div>
            <h3 className="mb-1 text-sm">Original task</h3>
            <p className="text-sm">{item.task}</p>
          </div>
          <div>
            <h3 className="mb-1 text-sm">Exact action: <Code>{item.tool}</Code></h3>
            <Arguments value={item.arguments} />
          </div>
          <div>
            <h3 className="mb-1 text-sm">Why it needs a person</h3>
            <p className="text-sm">{item.reason}</p>
          </div>
          <Link to={`/runs/${item.run_id}`} className="inline-block text-sm text-blue hover:underline">Open the run</Link>
        </div>
        <details className="text-sm">
          <summary className="font-medium">What each security layer said</summary>
          <div className="mt-3"><VerdictView verdict={item.decision_detail} /></div>
        </details>
      </div>
      {item.status === "PENDING" ? (
        <div className="mt-5 border-t pt-4">
          {item.can_decide ? (
            <div className="flex flex-wrap items-end gap-3">
              <div className="min-w-56 flex-1"><Field label="Note for the record"><Input maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} /></Field></div>
              <Button variant="secondary" disabled={decide.isPending} busy={decide.isPending && decide.variables === "reject"} onClick={() => decide.mutate("reject")}>Reject</Button>
              <Button variant="approve" disabled={decide.isPending} busy={decide.isPending && decide.variables === "approve"} onClick={() => decide.mutate("approve")}>Approve and execute</Button>
            </div>
          ) : (
            <div className="flex flex-wrap items-center justify-between gap-3 text-sm">
              <p className="max-w-[60ch] text-muted">{canOperate ? "You started this run, so someone else has to decide. That keeps one compromised account from approving its own payments." : "Your role can view requests but not decide them."}</p>
              {other && <Button variant="secondary" onClick={switchIdentity}>Continue as {other.display_name}</Button>}
            </div>
          )}
          {decide.error && <ErrorNote error={decide.error} />}
          <p className="mt-3 text-sm text-muted">Expires {dateTime(item.expires_at)}.</p>
        </div>
      ) : (
        <p className="mt-4 border-t pt-3 text-sm text-muted">{item.decided_at && `Decided ${dateTime(item.decided_at)}.`} {item.decision_note && `Note: ${item.decision_note}`}</p>
      )}
    </Panel>
  );
}

function Requests({ status }: { status?: string }) {
  const [offset, setOffset] = useState(0);
  const list = useQuery({ queryKey: ["approvals", status, offset], queryFn: () => api.get<Page<Approval>>(`/approvals${query({ status, limit: 10, offset })}`) });
  return (
    <Load query={list}>
      {(data) =>
        data.items.length ? (
          <div className="space-y-6">
            {data.items.map((item) => <Request key={item.id} item={item} />)}
            <Pager total={data.total} limit={10} offset={offset} onChange={setOffset} />
          </div>
        ) : (
          <Panel><Empty title={status ? "Nothing is waiting" : "No requests yet"}>Payments, emails and customer exports stop here before they run. To see one, run <Link className="text-blue underline" to="/attack-lab?scenario=approved-payment">a genuine payment</Link>.</Empty></Panel>
        )
      }
    </Load>
  );
}

export default function Approvals() {
  return (
    <>
      <PageHeader title="Approvals">An approval covers one exact action, once. The firewall checks it again just before it runs.</PageHeader>
      <Tabs defaultValue="pending">
        <TabsList className="mb-6"><TabsTrigger value="pending">Waiting</TabsTrigger><TabsTrigger value="all">All requests</TabsTrigger></TabsList>
        <TabsContent value="pending"><Requests status="PENDING" /></TabsContent>
        <TabsContent value="all"><Requests /></TabsContent>
      </Tabs>
    </>
  );
}
