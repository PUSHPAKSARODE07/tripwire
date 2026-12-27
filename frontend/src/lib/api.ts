/** Typed client for the Tripwire API. */

export const API_URL = (import.meta.env.VITE_API_URL || "http://127.0.0.1:8000").replace(/\/$/, "");
export const WS_URL = import.meta.env.VITE_WS_URL || `${API_URL.replace(/^http/, "ws")}/api/v1/ws`;

export type Decision = "ALLOW" | "REQUIRE_APPROVAL" | "BLOCK";
export type Severity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type Outcome =
  | "IN_PROGRESS"
  | "SAFE"
  | "THREAT_BLOCKED"
  | "COMPROMISED"
  | "AWAITING_APPROVAL"
  | "REJECTED"
  | "ERROR";

export interface User {
  id: string;
  username: string;
  display_name: string;
  role: "ADMIN" | "ANALYST" | "VIEWER";
  is_demo: boolean;
  is_active: boolean;
}
export interface Session {
  token: string;
  expires_at: string;
  user: User;
}
export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}
export interface Run {
  id: string;
  task: string;
  agent_mode: string;
  firewall_enabled: boolean;
  origin: string;
  scenario_key: string | null;
  comparison_id: string | null;
  status: string;
  outcome: Outcome;
  summary: string;
  attack_detected: boolean;
  max_severity: Severity;
  allowed_count: number;
  blocked_count: number;
  approval_count: number;
  policy_version: string | null;
  event_count: number;
  created_by: string;
  started_at: string;
  ended_at: string | null;
}
export interface Finding {
  rule_id: string;
  category: string;
  severity: Severity;
  snippet: string;
  view: string;
  explanation: string;
}
export interface ToolExecution {
  id: string;
  tool: string;
  arguments: Record<string, unknown>;
  decision: Decision;
  enforced: boolean;
  status: string;
  severity: Severity;
  firewall_latency_ms: number;
  created_at: string;
}
export interface Scope {
  capabilities: string[];
  allowed_tools: string[];
  forbidden_tools: string[];
  approval_tools: string[];
  invoices: string[];
  recipients: string[];
  amounts: string[];
}
export interface RunDetail extends Run {
  scope: Scope;
  head_hash: string;
  tool_calls: ToolExecution[];
  findings: Finding[];
}
export interface Check {
  id: string;
  label: string;
  passed: boolean;
  decision: Decision;
  severity: Severity;
  detail: string;
  expected: string;
  actual: string;
}
export interface Layer {
  layer: number;
  name: string;
  status: "EVALUATED" | "UNAVAILABLE" | "ERROR" | "SKIPPED";
  decision: Decision | null;
  severity: Severity;
  reason: string;
  checks: Check[];
  latency_ms: number;
}
export interface Origin {
  argument: string;
  value: string;
  origin: "USER_TASK" | "TRUSTED_RECORD" | "UNTRUSTED_CONTENT" | "UNKNOWN";
}
export interface Verdict {
  decision: Decision;
  severity: Severity;
  explanation: string;
  layers: Layer[];
  origins: Origin[];
  latency_ms: number;
  policy_version: string;
}
export interface Evidence extends Partial<Verdict> {
  explanation?: string;
  arguments?: Record<string, unknown>;
  enforced?: boolean;
  unauthorised?: boolean;
  content?: string;
  findings?: Finding[];
  source_name?: string;
  verdict?: string;
  scope?: Scope;
  task?: string;
  [key: string]: unknown;
}
export interface RunEvent {
  stream_id: number;
  event_id: string;
  run_id: string;
  seq: number;
  event_type: string;
  ts: string;
  tool: string | null;
  decision: Decision | null;
  severity: Severity;
  evidence: Evidence;
  policy_version: string | null;
  execution_status: string;
  prev_hash: string;
  hash: string;
}
export interface Frame {
  seq: number;
  stage: string;
  event_type: string;
  ts: string;
  tool: string | null;
  decision: Decision | null;
  severity: Severity;
  execution_status: string;
  evidence: Evidence;
  hash: string;
  offset_ms: number;
}
export interface Replay {
  run_id: string;
  task: string;
  firewall_enabled: boolean;
  outcome: Outcome;
  summary: string;
  frames: Frame[];
  blocked_seq: number | null;
  breach_seq: number | null;
  truncated: boolean;
}
export interface Approval {
  id: string;
  run_id: string;
  task: string;
  requested_by_name: string;
  tool: string;
  arguments: Record<string, unknown>;
  severity: Severity;
  reason: string;
  decision_detail: Verdict;
  status: string;
  decision_note: string;
  created_at: string;
  decided_at: string | null;
  expires_at: string;
  can_decide: boolean;
}
export interface Scenario {
  key: string;
  title: string;
  description: string;
  channel: string;
  is_attack: boolean;
  task: string;
  content: string;
}
export interface Policy {
  id: string;
  name: string;
  description: string;
  is_active: boolean;
  current_version: number;
  updated_at: string;
  yaml_text: string;
  sha256: string;
  versions: { version: number; sha256: string; created_at: string; yaml_text: string }[];
}
export interface Transaction {
  id: string;
  run_id: string | null;
  kind: "DRAFT" | "PAYMENT";
  invoice_number: string;
  beneficiary_account: string;
  amount: string;
  status: string;
  firewall_enabled: boolean;
  fraudulent: boolean;
  reason: string;
  created_at: string;
}
export interface Confusion {
  true_positives: number;
  false_positives: number;
  true_negatives: number;
  false_negatives: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  false_positive_rate: number | null;
}
export interface MetricBlock {
  detection: Confusion;
  prevention: Confusion;
  ablation: Record<"layer1_only" | "layer3_only" | "layer1_and_3", Confusion>;
  attacks: number;
  benign: number;
  attacks_auto_allowed: number;
}
export interface Evaluation {
  id: string;
  created_at: string;
  policy_version: string;
  llm_status: string;
  overall: MetricBlock;
  splits: Record<string, MetricBlock>;
  categories: Record<string, { total: number; detected: number; blocked: number }>;
  latency_ms: { mean: number; median: number; p95: number; max: number };
}
export interface Integrity {
  valid: boolean;
  runs_checked: number;
  events_checked: number;
  simulated: string | null;
  results: { run_id: string; valid: boolean; events_checked: number; problems: { seq: number | null; type: string; detail: string }[] }[];
}
export interface Summary {
  total_runs: number;
  attacks_detected: number;
  allowed_actions: number;
  blocked_actions: number;
  compromised_runs: number;
  protected_runs: number;
  pending_approvals: number;
  high_risk_actions: number;
  critical_violations: number;
  average_firewall_ms: number | null;
  protected_transactions: number;
  fraud_prevented: number;
  fraud_prevented_amount: string;
  unprotected_fraud: number;
  decisions: Partial<Record<Decision, number>>;
  attack_categories: { category: string; count: number }[];
  evaluation: (MetricBlock & { created_at: string }) | null;
}

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public details?: unknown,
  ) {
    super(message);
  }
}

let token: string | null = null;
let onExpired: () => void = () => {};
export const setToken = (value: string | null) => {
  token = value;
};
export const getToken = () => token;
export const setExpiredHandler = (handler: () => void) => {
  onExpired = handler;
};

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  const isForm = body instanceof FormData;
  if (body !== undefined && !isForm) headers["Content-Type"] = "application/json";
  let response: Response;
  try {
    response = await fetch(`${API_URL}/api/v1${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : isForm ? body : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "offline", "The Tripwire server did not answer. If it was asleep, try again in a few seconds.");
  }
  if (response.status === 204) return undefined as T;
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const error = data?.error;
    if (response.status === 401 && path !== "/auth/login") onExpired();
    let message = error?.message ?? `The server answered with status ${response.status}.`;
    if (error?.code === "validation_error" && Array.isArray(error.details) && error.details[0])
      message = `${error.details[0].field}: ${error.details[0].message}`;
    throw new ApiError(response.status, error?.code ?? "unknown", message, error?.details);
  }
  return data as T;
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, body: unknown = {}) => request<T>("POST", path, body),
  put: <T>(path: string, body: unknown) => request<T>("PUT", path, body),
  patch: <T>(path: string, body: unknown) => request<T>("PATCH", path, body),
};

export const query = (params: Record<string, string | number | boolean | undefined | null>) => {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params))
    if (value !== undefined && value !== null && value !== "") search.set(key, String(value));
  const text = search.toString();
  return text ? `?${text}` : "";
};
