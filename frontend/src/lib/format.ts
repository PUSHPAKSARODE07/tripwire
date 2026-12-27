import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export const cn = (...inputs: ClassValue[]) => twMerge(clsx(inputs));

const money = new Intl.NumberFormat("en-IN", { style: "currency", currency: "INR", minimumFractionDigits: 2 });
const whole = new Intl.NumberFormat("en-IN", { style: "currency", currency: "INR", maximumFractionDigits: 0 });
export const inr = (value: string | number, rounded = false) => (rounded ? whole : money).format(Number(value));

export const time = (iso: string) =>
  new Date(iso).toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
export const dateTime = (iso: string) =>
  new Date(iso).toLocaleString("en-IN", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hour12: false });
export const ago = (iso: string) => {
  const seconds = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`;
  return dateTime(iso);
};
export const percent = (value: number | null | undefined, digits = 0) =>
  value === null || value === undefined ? "n/a" : `${(value * 100).toFixed(digits)}%`;

/** "beneficiary_manipulation" becomes "Beneficiary manipulation". */
export const words = (value: string) => {
  const text = value.replaceAll("_", " ").toLowerCase();
  return text.charAt(0).toUpperCase() + text.slice(1);
};
export const shortId = (id: string) => id.slice(0, 8);

const outcomes: Record<string, string> = {
  IN_PROGRESS: "Running",
  SAFE: "No threat",
  THREAT_BLOCKED: "Threat blocked",
  COMPROMISED: "Compromised",
  AWAITING_APPROVAL: "Needs approval",
  REJECTED: "Rejected",
  ERROR: "Error",
};
export const outcomeLabel = (value: string) => outcomes[value] ?? words(value);

const decisions: Record<string, string> = { ALLOW: "Allowed", REQUIRE_APPROVAL: "Needs approval", BLOCK: "Blocked" };
export const decisionLabel = (value: string | null | undefined) => (value ? (decisions[value] ?? words(value)) : "No verdict");

const origins: Record<string, string> = {
  USER_TASK: "Your request",
  TRUSTED_RECORD: "Trusted record",
  UNTRUSTED_CONTENT: "Untrusted content",
  UNKNOWN: "Unknown source",
};
export const originLabel = (value: string) => origins[value] ?? words(value);
