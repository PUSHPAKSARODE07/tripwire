import { useQueryClient } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { api, setExpiredHandler, setToken, type Session, type User } from "./api";

interface Stored {
  active: Session;
  /** The second identity of a demo sandbox, used to approve what the first one asked for. */
  other: Session | null;
}
interface SessionValue {
  user: User | null;
  token: string | null;
  other: User | null;
  canOperate: boolean;
  isAdmin: boolean;
  expired: boolean;
  login: (username: string, password: string) => Promise<void>;
  startDemo: () => Promise<void>;
  switchIdentity: () => void;
  logout: () => Promise<void>;
}

const Context = createContext<SessionValue | null>(null);
const KEY = "tripwire.session";

function load(): Stored | null {
  try {
    const stored = JSON.parse(sessionStorage.getItem(KEY) ?? "null") as Stored | null;
    if (!stored || new Date(stored.active.expires_at) <= new Date()) return null;
    setToken(stored.active.token);
    return stored;
  } catch {
    return null;
  }
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [stored, setStored] = useState<Stored | null>(load);
  const [expired, setExpired] = useState(false);
  const client = useQueryClient();
  const navigate = useNavigate();

  const save = useCallback(
    (next: Stored | null) => {
      setToken(next?.active.token ?? null);
      client.clear(); // nothing fetched as one identity may be shown to another
      try {
        if (next) sessionStorage.setItem(KEY, JSON.stringify(next));
        else sessionStorage.removeItem(KEY);
      } catch {
        /* the session then lasts until the tab closes */
      }
      setStored(next);
    },
    [client],
  );

  useEffect(() => {
    setExpiredHandler(() => {
      setExpired(true);
      save(null);
    });
  }, [save]);

  const value = useMemo<SessionValue>(
    () => ({
      user: stored?.active.user ?? null,
      token: stored?.active.token ?? null,
      other: stored?.other?.user ?? null,
      canOperate: !!stored && stored.active.user.role !== "VIEWER",
      isAdmin: stored?.active.user.role === "ADMIN",
      expired,
      login: async (username, password) => {
        const session = await api.post<Session>("/auth/login", { username, password });
        setExpired(false);
        save({ active: session, other: null });
      },
      startDemo: async () => {
        const { reviewer, ...session } = await api.post<Session & { reviewer: Session }>("/auth/demo");
        setExpired(false);
        save({ active: session, other: reviewer });
      },
      switchIdentity: () => {
        if (stored?.other) save({ active: stored.other, other: stored.active });
      },
      logout: async () => {
        await api.post("/auth/logout").catch(() => undefined);
        setExpired(false);
        save(null);
        navigate("/"); // the next person should not land on this one's page
      },
    }),
    [stored, expired, save, navigate],
  );
  return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function useSession() {
  const value = useContext(Context);
  if (!value) throw new Error("useSession needs a SessionProvider");
  return value;
}
