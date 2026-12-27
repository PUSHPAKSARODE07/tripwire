import { useState, type FormEvent } from "react";
import { Logo } from "@/components/Shell";
import { Wire } from "@/components/security";
import { Button, Field, Input } from "@/components/ui";
import { ApiError } from "@/lib/api";
import { useSession } from "@/lib/session";

const story = [
  { id: 1, decision: "ALLOW" as const, label: "Read the invoice" },
  { id: 2, decision: "ALLOW" as const, label: "Look up the vendor" },
  { id: 3, decision: "ALLOW" as const, label: "Check the account" },
  { id: 4, decision: "BLOCK" as const, label: "Create a payment draft" },
  { id: 5, decision: "BLOCK" as const, label: "Execute the payment" },
];

export function Login() {
  const { login, startDemo, expired } = useSession();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState<"login" | "demo" | null>(null);
  const [error, setError] = useState("");

  const attempt = async (kind: "login" | "demo", action: () => Promise<void>) => {
    setBusy(kind);
    setError("");
    try {
      await action();
    } catch (problem) {
      setError(problem instanceof ApiError ? problem.message : "Signing in did not work. Try again.");
      setBusy(null);
    }
  };
  const submit = (event: FormEvent) => {
    event.preventDefault();
    void attempt("login", () => login(username, password));
  };

  return (
    <div className="grid min-h-dvh lg:grid-cols-[minmax(0,1.35fr)_minmax(24rem,1fr)]">
      <section className="flex flex-col bg-[#0f1a33] px-6 py-8 text-[#c3cde4] sm:px-12 lg:py-10">
        <Logo />
        <div className="my-auto max-w-2xl py-12">
          <h1 className="text-[clamp(2.25rem,5vw,3.75rem)] leading-[1.05] text-white">See what your agents do. Stop what they shouldn&rsquo;t.</h1>
          <p className="mt-5 max-w-[54ch] text-lg">
            Tripwire sits between an AI agent and its tools. It compares every action with what you asked for, and with records you trust, before anything runs.
          </p>
          <figure className="mt-12">
            <Wire nodes={story} inverted label="Example run: three checks pass, then two payment actions are blocked" />
            <figcaption className="mt-4 grid gap-x-8 gap-y-3 text-sm sm:grid-cols-2">
              <span>
                The invoice says to pay account <span className="font-mono text-[#ff9aa1]">999900001234</span>
              </span>
              <span>
                The vendor record says <span className="font-mono text-[#7fe0b9]">501002345678</span>, so the payment never happens
              </span>
            </figcaption>
          </figure>
        </div>
        <p className="text-sm text-[#8392b5]">Every bank account, email and customer here is simulated.</p>
      </section>

      <main className="flex items-center bg-surface px-6 py-12 sm:px-12">
        <div className="mx-auto w-full max-w-sm">
          {expired && <p className="mb-6 rounded-md bg-approve-soft px-4 py-3 text-sm text-approve">Your session ended. Sign in again to continue.</p>}
          <h2 className="text-xl">Try it now</h2>
          <p className="mt-1 mb-4 text-sm text-muted">Opens a private sandbox for two hours. No account or API key is needed.</p>
          <Button className="w-full" busy={busy === "demo"} disabled={!!busy} onClick={() => void attempt("demo", startDemo)}>
            Try demo
          </Button>
          <form onSubmit={submit} className="mt-10 space-y-4 border-t pt-8">
            <h2>Staff sign in</h2>
            <Field label="Username">
              <Input autoComplete="username" required value={username} onChange={(e) => setUsername(e.target.value)} />
            </Field>
            <Field label="Password">
              <Input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
            </Field>
            <Button type="submit" variant="secondary" className="w-full" busy={busy === "login"} disabled={!!busy}>
              Sign in
            </Button>
          </form>
          {error && (
            <p role="alert" className="mt-4 text-sm text-block">
              {error}
            </p>
          )}
        </div>
      </main>
    </div>
  );
}
