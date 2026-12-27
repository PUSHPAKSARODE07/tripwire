import { useQueryClient } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { toast } from "sonner";
import { WS_URL } from "./api";
import { words } from "./format";
import { useSession } from "./session";

export type LinkState = "connecting" | "live" | "offline";
const Context = createContext<LinkState>("offline");
export const useLinkState = () => useContext(Context);

/**
 * One socket for the whole app. Messages only say that something changed; the data itself is always
 * refetched over REST, so a dropped connection never leaves the screen with a gap.
 */
export function RealtimeProvider({ children }: { children: ReactNode }) {
  const { token } = useSession();
  const client = useQueryClient();
  const [state, setState] = useState<LinkState>("connecting");
  const refresh = useRef<ReturnType<typeof setTimeout>>(undefined);

  useEffect(() => {
    if (!token) return;
    let socket: WebSocket | undefined;
    let retry: ReturnType<typeof setTimeout> | undefined;
    let attempts = 0;
    let closed = false;

    const refetchSoon = () => {
      clearTimeout(refresh.current);
      refresh.current = setTimeout(() => {
        for (const key of ["dashboard", "activity", "wire", "runs", "run", "approvals", "transactions", "events", "invoices"])
          void client.invalidateQueries({ queryKey: [key] });
      }, 400);
    };

    const connect = () => {
      setState("connecting");
      socket = new WebSocket(WS_URL);
      socket.onopen = () => socket?.send(JSON.stringify({ type: "auth", token }));
      socket.onmessage = ({ data }) => {
        const message = JSON.parse(data as string);
        if (message.type === "ready") {
          if (attempts > 0) refetchSoon(); // catch up on what happened while disconnected
          attempts = 0;
          setState("live");
        } else if (message.type !== "ping") {
          refetchSoon();
          if (message.event_type === "TOOL_BLOCKED" && message.severity === "CRITICAL")
            toast.error(`Blocked: ${words(message.tool ?? "action")}`, { description: String(message.explanation).split(". ")[0], id: message.run_id });
          if (message.type === "approval" && message.status === "PENDING")
            toast.warning("An action needs approval", { id: message.approval_id });
        }
      };
      socket.onclose = ({ code }) => {
        if (closed) return;
        setState("offline");
        if (code === 4401 || code === 4403) return; // not signed in, or this site is not allowed: retrying will not help
        attempts += 1;
        retry = setTimeout(connect, Math.min(1000 * 2 ** attempts, 20_000));
      };
    };
    connect();
    return () => {
      closed = true;
      clearTimeout(retry);
      clearTimeout(refresh.current);
      socket?.close();
    };
  }, [token, client]);

  return <Context.Provider value={state}>{children}</Context.Provider>;
}
