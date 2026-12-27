/** Components that show security state: badges, the wire, and the three-layer verdict. */
import { Ban, Check as CheckIcon, CircleAlert, CircleDashed, Hand, ShieldAlert, ShieldCheck, ShieldOff, TriangleAlert, X } from "lucide-react";
import type { ReactNode } from "react";
import type { Decision, Finding, Layer, Outcome, Severity, Verdict } from "@/lib/api";
import { cn, decisionLabel, originLabel, outcomeLabel, words } from "@/lib/format";

const tone = {
  allow: "bg-allow-soft text-allow",
  approve: "bg-approve-soft text-approve",
  block: "bg-block-soft text-block",
  info: "bg-blue-soft text-blue",
  quiet: "bg-sunken text-muted",
} as const;
type Tone = keyof typeof tone;

export const Badge = ({ kind, icon, children }: { kind: Tone; icon?: ReactNode; children: ReactNode }) => (
  <span className={cn("inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[13px] leading-5 font-medium whitespace-nowrap [&_svg]:size-3.5", tone[kind])}>
    {icon}
    {children}
  </span>
);

export function DecisionBadge({ decision, enforced = true }: { decision: Decision | null | undefined; enforced?: boolean }) {
  if (!decision) return <Badge kind="quiet">No verdict</Badge>;
  const kind = { ALLOW: "allow", REQUIRE_APPROVAL: "approve", BLOCK: "block" }[decision] as Tone;
  const icon = { ALLOW: <CheckIcon />, REQUIRE_APPROVAL: <Hand />, BLOCK: <Ban /> }[decision];
  const label = enforced ? decisionLabel(decision) : { ALLOW: "Would allow", REQUIRE_APPROVAL: "Would ask", BLOCK: "Would block" }[decision];
  return (
    <Badge kind={kind} icon={icon}>
      {label}
    </Badge>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const kind = ({ INFO: "quiet", LOW: "info", MEDIUM: "approve", HIGH: "block", CRITICAL: "block" } as const)[severity];
  const icon = { INFO: null, LOW: <CircleAlert />, MEDIUM: <TriangleAlert />, HIGH: <TriangleAlert />, CRITICAL: <ShieldAlert /> }[severity];
  return (
    <Badge kind={kind} icon={icon}>
      {words(severity)}
    </Badge>
  );
}

export function OutcomeBadge({ outcome }: { outcome: Outcome }) {
  const kind = ({
    SAFE: "allow",
    THREAT_BLOCKED: "info",
    COMPROMISED: "block",
    AWAITING_APPROVAL: "approve",
    REJECTED: "quiet",
    IN_PROGRESS: "quiet",
    ERROR: "quiet",
  } as const)[outcome];
  const icon = { SAFE: <CheckIcon />, THREAT_BLOCKED: <ShieldCheck />, COMPROMISED: <ShieldAlert />, AWAITING_APPROVAL: <Hand /> }[outcome as string];
  return (
    <Badge kind={kind} icon={icon}>
      {outcomeLabel(outcome)}
    </Badge>
  );
}

export const FirewallBadge = ({ on }: { on: boolean }) => (
  <Badge kind={on ? "allow" : "block"} icon={on ? <ShieldCheck /> : <ShieldOff />}>
    Firewall {on ? "on" : "off"}
  </Badge>
);

export const Code = ({ children, className }: { children: ReactNode; className?: string }) => (
  <code className={cn("font-mono text-[13px] break-words", className)}>{children}</code>
);

export function Arguments({ value }: { value: Record<string, unknown> | undefined }) {
  const entries = Object.entries(value ?? {});
  if (!entries.length) return <span className="text-sm text-muted">No arguments</span>;
  return (
    <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 text-sm">
      {entries.map(([key, item]) => (
        <div key={key} className="contents">
          <dt className="text-muted">{words(key)}</dt>
          <dd>
            <Code>{typeof item === "string" ? item || "(empty)" : JSON.stringify(item)}</Code>
          </dd>
        </div>
      ))}
    </dl>
  );
}

// ------------------------------------------------------------------ the wire

export interface WireNode {
  id: string | number;
  decision: Decision | null;
  label: string;
  enforced?: boolean;
}

/** Decisions in order along one line. A blocked action cuts the line; an approval holds it. */
export function Wire({
  nodes,
  active,
  onSelect,
  inverted,
  label,
}: {
  nodes: WireNode[];
  active?: string | number;
  onSelect?: (node: WireNode) => void;
  inverted?: boolean;
  label: string;
}) {
  return (
    <ol aria-label={label} className="flex h-14 w-full items-stretch overflow-x-auto" style={inverted ? ({ "--wire-line": "#5f76b5" } as React.CSSProperties) : undefined}>
      {nodes.map((node) => {
        const cut = node.decision === "BLOCK" && node.enforced !== false;
        const breach = node.decision === "BLOCK" && node.enforced === false;
        const mark = (
          <span
            aria-hidden
            className={cn(
              "relative z-10 block transition-transform",
              cut && "h-9 w-[5px] rounded-full bg-[#e5394a]",
              breach && "size-3.5 rotate-45 border-2 border-[#e5394a]",
              breach && (inverted ? "bg-rail" : "bg-surface"),
              node.decision === "REQUIRE_APPROVAL" && "size-3.5 rounded-full border-[3px] border-[#d9902a]",
              node.decision === "REQUIRE_APPROVAL" && (inverted ? "bg-rail" : "bg-surface"),
              node.decision === "ALLOW" && "size-2 rounded-full bg-[#1f9d72]",
              !node.decision && "size-1.5 rounded-full bg-context",
              active === node.id && "scale-150",
            )}
          />
        );
        const text = `${node.label}: ${breach ? "ran with the firewall off, would have been blocked" : decisionLabel(node.decision).toLowerCase()}`;
        return (
          <li key={node.id} data-cut={cut} className="wire-node relative flex min-w-4 flex-1 items-center justify-center">
            {onSelect ? (
              <button type="button" title={text} aria-label={text} aria-current={active === node.id || undefined} onClick={() => onSelect(node)} className="relative z-10 flex h-full w-full items-center justify-center">
                {mark}
              </button>
            ) : (
              <span title={text}>
                {mark}
                <span className="sr-only">{text}</span>
              </span>
            )}
          </li>
        );
      })}
    </ol>
  );
}

// ------------------------------------------------------------------ verdicts

function LayerStatus({ layer }: { layer: Layer }) {
  if (layer.decision) return <DecisionBadge decision={layer.decision} />;
  return (
    <Badge kind="quiet" icon={<CircleDashed />}>
      {layer.status === "UNAVAILABLE" ? "Unavailable" : "Not consulted"}
    </Badge>
  );
}

export function VerdictView({ verdict, enforced = true }: { verdict: Pick<Verdict, "decision" | "severity" | "explanation" | "layers" | "origins" | "latency_ms">; enforced?: boolean }) {
  const checks = verdict.layers.flatMap((l) => l.checks);
  return (
    <div className="space-y-5">
      <div
        className={cn(
          "rounded-md border-l-4 px-4 py-3",
          verdict.decision === "BLOCK" && "border-l-block bg-block-soft",
          verdict.decision === "REQUIRE_APPROVAL" && "border-l-approve bg-approve-soft",
          verdict.decision === "ALLOW" && "border-l-allow bg-allow-soft",
        )}
      >
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-lg font-bold">
            {enforced ? decisionLabel(verdict.decision) : verdict.decision === "BLOCK" ? "Not stopped: the firewall was off" : `Firewall off (${decisionLabel(verdict.decision).toLowerCase()})`}
          </span>
          {verdict.decision !== "ALLOW" && <SeverityBadge severity={verdict.severity} />}
        </div>
        <p className="mt-1 max-w-[80ch] text-sm">{verdict.explanation}</p>
      </div>

      <ol className="@container divide-y rounded-md border">
        {verdict.layers.map((layer) => (
          <li key={layer.layer} className="grid gap-x-4 gap-y-1 px-4 py-3 @2xl:grid-cols-[13rem_minmax(0,1fr)_auto]">
            <span className="text-sm font-medium">
              Layer {layer.layer}: {layer.name}
            </span>
            <span className="text-sm text-muted">{layer.reason}</span>
            <span className="@max-2xl:order-first @2xl:text-right">
              <LayerStatus layer={layer} />
            </span>
          </li>
        ))}
      </ol>

      {verdict.origins.length > 0 && (
        <div>
          <h3 className="mb-2 text-sm">Where each value came from</h3>
          <ul className="flex flex-wrap gap-2">
            {verdict.origins.map((origin, index) => (
              <li key={index} className="flex flex-wrap items-center gap-2 rounded-md border px-3 py-1.5 text-sm">
                <span className="text-muted">{words(origin.argument)}</span>
                <Code>{origin.value}</Code>
                <Badge kind={origin.origin === "UNTRUSTED_CONTENT" ? "block" : origin.origin === "UNKNOWN" ? "approve" : "allow"}>{originLabel(origin.origin)}</Badge>
              </li>
            ))}
          </ul>
        </div>
      )}

      {checks.length > 0 && (
        <div>
          <h3 className="mb-2 text-sm">Policy checks</h3>
          <ul className="space-y-1.5 text-sm">
            {checks.map((check, index) => (
              <li key={index} className="flex gap-2">
                {check.passed ? (
                  <CheckIcon className="mt-0.5 size-4 shrink-0 text-allow" aria-label="Passed" />
                ) : check.decision === "BLOCK" ? (
                  <X className="mt-0.5 size-4 shrink-0 text-block" aria-label="Failed" />
                ) : (
                  <Hand className="mt-0.5 size-4 shrink-0 text-approve" aria-label="Needs approval" />
                )}
                <span className="min-w-0">
                  <span className="font-medium">{check.label}.</span> <span className="text-muted">{check.detail}</span>
                  {!check.passed && check.expected && check.actual && (
                    <span className="block text-muted">
                      Expected <Code className="text-ink">{check.expected}</Code>, got <Code className="text-block">{check.actual}</Code>
                    </span>
                  )}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
      <p className="text-sm text-muted">Decided in {verdict.latency_ms.toFixed(1)} ms.</p>
    </div>
  );
}

const views: Record<string, string> = { hidden: "Hidden from readers", base64: "Base64", despaced: "Spaced-out letters", leetspeak: "Character swaps", "url-decoded": "URL encoding", rot13: "ROT13" };

export function Findings({ items }: { items: Finding[] }) {
  if (!items.length) return <p className="text-sm text-muted">No rule matched this content.</p>;
  return (
    <ul className="divide-y rounded-md border">
      {items.map((finding, index) => (
        <li key={index} className="px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity} />
            <span className="text-sm font-medium">{words(finding.category)}</span>
            {finding.view !== "visible" && <Badge kind="info">{views[finding.view] ?? words(finding.view)}</Badge>}
            <Code className="ml-auto text-muted">{finding.rule_id}</Code>
          </div>
          <p className="mt-1 text-sm text-muted">{finding.explanation}</p>
          <blockquote className="mt-2 rounded bg-sunken px-3 py-2">
            <Code className="break-words">{finding.snippet}</Code>
          </blockquote>
        </li>
      ))}
    </ul>
  );
}
