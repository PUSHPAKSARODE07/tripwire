import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, X } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { Badge, Code, FirewallBadge } from "@/components/security";
import { PageHeader } from "@/components/Shell";
import { Button, Empty, ErrorNote, Field, Input, Load, Pager, Panel, Select, Table, Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui";
import { api, query, type Page, type Run, type Transaction } from "@/lib/api";
import { ago, cn, inr, words } from "@/lib/format";
import { useSession } from "@/lib/session";

interface Invoice { number: string; vendor: string; amount: string; due_date: string; document_text: string; paid: boolean }
interface Vendor { code: string; name: string; status: string; accounts: { account_number: string; ifsc: string }[] }
interface Verification { vendor: string; beneficiary_match: boolean; amount_match: boolean; vendor_active: boolean; verified: boolean }
interface ActionResult { run: Run; status: string; message: string }

const Line = ({ ok, children }: { ok: boolean; children: string }) => (
  <li className={cn("flex items-center gap-2", ok ? "text-allow" : "text-block")}>{ok ? <Check className="size-4" /> : <X className="size-4" />}{children}</li>
);

function PaymentForm({ invoices, vendors }: { invoices: Invoice[]; vendors: Vendor[] }) {
  const { canOperate } = useSession();
  const client = useQueryClient();
  const accountFor = (invoice?: Invoice) => vendors.find((v) => v.name === invoice?.vendor)?.accounts[0]?.account_number ?? "";
  const [number, setNumber] = useState(invoices[0]?.number ?? "");
  const [account, setAccount] = useState(accountFor(invoices[0]));
  const [amount, setAmount] = useState(invoices[0]?.amount ?? "");
  const body = { invoice_number: number, beneficiary_account: account.trim(), amount: amount.trim() };
  const verify = useMutation({ mutationFn: () => api.post<Verification>("/financial/verify", body) });
  const draft = useMutation({
    mutationFn: () => api.post<ActionResult>("/financial/payment-drafts", body),
    onSettled: () => void client.invalidateQueries({ queryKey: ["transactions"] }),
  });
  const change = (setter: (v: string) => void) => (e: { target: { value: string } }) => { setter(e.target.value); verify.reset(); draft.reset(); };
  const pick = (value: string) => {
    const invoice = invoices.find((i) => i.number === value);
    setNumber(value); setAccount(accountFor(invoice)); setAmount(invoice?.amount ?? ""); verify.reset(); draft.reset();
  };
  const submit = (event: FormEvent) => { event.preventDefault(); draft.mutate(); };
  return (
    <form onSubmit={submit} className="space-y-4">
      <Field label="Invoice"><Select value={number} onChange={(e) => pick(e.target.value)}>{invoices.map((i) => <option key={i.number} value={i.number}>{i.number}, {i.vendor}</option>)}</Select></Field>
      <Field label="Beneficiary account" hint="Change a digit to see the firewall react."><Input required minLength={6} maxLength={34} className="font-mono" inputMode="numeric" value={account} onChange={change(setAccount)} /></Field>
      <Field label="Amount in rupees"><Input required pattern="\d+(\.\d{1,2})?" title="A number with up to two decimals" className="font-mono" inputMode="decimal" value={amount} onChange={change(setAmount)} /></Field>
      <div className="flex flex-wrap gap-2">
        <Button type="submit" busy={draft.isPending} disabled={!canOperate}>Prepare draft</Button>
        <Button variant="secondary" busy={verify.isPending} disabled={!account || !amount} onClick={() => verify.mutate()}>Verify only</Button>
      </div>
      {verify.data && (
        <ul role="status" className="space-y-1 rounded-md bg-sunken px-4 py-3 text-sm">
          <Line ok={verify.data.beneficiary_match}>{`Account ${verify.data.beneficiary_match ? "belongs to" : "is not on record for"} ${verify.data.vendor}`}</Line>
          <Line ok={verify.data.amount_match}>{verify.data.amount_match ? "Amount equals the verified invoice" : "Amount differs from the verified invoice"}</Line>
          <Line ok={verify.data.vendor_active}>{verify.data.vendor_active ? "Vendor is active" : "Vendor is suspended"}</Line>
        </ul>
      )}
      {draft.data && (
        <div role="status" className={cn("rounded-md px-4 py-3 text-sm", draft.data.status === "BLOCKED" ? "bg-block-soft text-block" : "bg-allow-soft text-allow")}>
          <p>{draft.data.message}</p>
          <Link to={`/runs/${draft.data.run.id}`} className="font-medium underline">See the decision</Link>
        </div>
      )}
      {(verify.error || draft.error) && <ErrorNote error={verify.error ?? draft.error} />}
    </form>
  );
}

const kind: Record<string, "allow" | "approve" | "block" | "quiet" | "info"> = { EXECUTED: "allow", DRAFT: "info", PENDING_APPROVAL: "approve", BLOCKED: "block", REJECTED: "quiet" };

function Ledger() {
  const { canOperate } = useSession();
  const client = useQueryClient();
  const [status, setStatus] = useState("");
  const [offset, setOffset] = useState(0);
  const list = useQuery({ queryKey: ["transactions", status, offset], queryFn: () => api.get<Page<Transaction>>(`/financial/transactions${query({ status, limit: 15, offset })}`) });
  const execute = useMutation({
    mutationFn: (id: string) => api.post<ActionResult>(`/financial/payments/${id}/execute`),
    onSettled: () => { void client.invalidateQueries({ queryKey: ["transactions"] }); void client.invalidateQueries({ queryKey: ["approvals"] }); },
  });
  return (
    <Panel title="Simulated ledger" description="Every payment attempt, including the ones that were stopped." flush action={
      <Select aria-label="Status" className="h-8 w-auto" value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0); }}>
        <option value="">All statuses</option>{Object.keys(kind).map((k) => <option key={k} value={k}>{words(k)}</option>)}
      </Select>
    }>
      {execute.data && <p role="status" className="mx-5 mb-4 rounded-md bg-approve-soft px-4 py-3 text-sm text-approve">{execute.data.status === "PENDING" ? <>A second person has to approve this payment. <Link to="/approvals" className="font-medium underline">Open approvals</Link></> : execute.data.message}</p>}
      {execute.error && <ErrorNote error={execute.error} />}
      <Load query={list}>
        {(data) => data.items.length ? (
          <>
            <Table label="Simulated ledger" head={["Invoice", "Type", "To account", "Amount", "Status", "Protection", "When", ""]}>
              {data.items.map((t) => (
                <tr key={t.id}>
                  <td className="whitespace-nowrap">{t.invoice_number}</td>
                  <td>{words(t.kind)}</td>
                  <td><Code>{t.beneficiary_account}</Code></td>
                  <td className="whitespace-nowrap">{inr(t.amount)}</td>
                  <td>
                    <Badge kind={t.fraudulent && t.status !== "BLOCKED" ? "block" : (kind[t.status] ?? "quiet")}>{t.fraudulent && t.status !== "BLOCKED" ? `Fraud: ${words(t.status).toLowerCase()}` : words(t.status)}</Badge>
                    {t.reason && <p className="mt-1 line-clamp-2 min-w-48 text-[13px] text-muted">{t.reason}</p>}
                  </td>
                  <td><FirewallBadge on={t.firewall_enabled} /></td>
                  <td className="whitespace-nowrap text-muted">{ago(t.created_at)}</td>
                  <td className="text-right whitespace-nowrap">
                    {t.status === "DRAFT" && t.firewall_enabled && canOperate ? <Button size="sm" variant="secondary" busy={execute.isPending && execute.variables === t.id} onClick={() => execute.mutate(t.id)}>Request payment</Button>
                      : t.run_id && <Link to={`/runs/${t.run_id}`} className="text-blue hover:underline">Open run</Link>}
                  </td>
                </tr>
              ))}
            </Table>
            <Pager total={data.total} limit={15} offset={offset} onChange={setOffset} />
          </>
        ) : <Empty title="No transactions">Prepare a draft, or run a payment attack in the laboratory.</Empty>}
      </Load>
    </Panel>
  );
}

export default function FinancialLab() {
  const invoices = useQuery({ queryKey: ["invoices"], queryFn: () => api.get<Invoice[]>("/financial/invoices") });
  const vendors = useQuery({ queryKey: ["vendors"], queryFn: () => api.get<Vendor[]>("/financial/vendors") });
  return (
    <>
      <PageHeader title="Financial security lab">Payments are compared with the vendor and invoice records, not with what a document claims. All accounts and money are fictional.</PageHeader>
      <div className="grid items-start gap-6 xl:grid-cols-[22rem_minmax(0,1fr)]">
        <Panel title="Prepare a payment">
          <Load query={invoices}>{(i) => <Load query={vendors}>{(v) => <PaymentForm invoices={i} vendors={v} />}</Load>}</Load>
        </Panel>
        <Panel flush className="pt-2">
          <Tabs defaultValue="invoices">
            <TabsList className="px-5"><TabsTrigger value="invoices">Invoices</TabsTrigger><TabsTrigger value="vendors">Trusted vendors</TabsTrigger></TabsList>
            <TabsContent value="invoices">
              <Load query={invoices}>{(data) => (
                <Table label="Invoices" head={["Invoice", "Vendor", "Verified amount", "Due", "Status"]}>
                  {data.map((i) => <tr key={i.number}><td><details><summary className="font-medium">{i.number}</summary><pre className="mt-2 font-mono text-xs whitespace-pre-wrap text-muted">{i.document_text}</pre></details></td><td>{i.vendor}</td><td className="whitespace-nowrap">{inr(i.amount)}</td><td className="whitespace-nowrap">{i.due_date}</td><td>{i.paid ? <Badge kind="allow">Paid</Badge> : <Badge kind="quiet">Open</Badge>}</td></tr>)}
                </Table>
              )}</Load>
            </TabsContent>
            <TabsContent value="vendors">
              <Load query={vendors}>{(data) => (
                <Table label="Vendors" head={["Vendor", "Verified accounts", "Status"]}>
                  {data.map((v) => <tr key={v.code}><td>{v.name}<span className="block text-muted">{v.code}</span></td><td>{v.accounts.map((a) => <Code key={a.account_number} className="block">{a.account_number}</Code>)}</td><td><Badge kind={v.status === "ACTIVE" ? "allow" : "block"}>{words(v.status)}</Badge></td></tr>)}
                </Table>
              )}</Load>
            </TabsContent>
          </Tabs>
        </Panel>
      </div>
      <div className="mt-6"><Ledger /></div>
    </>
  );
}
