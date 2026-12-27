import { useMutation } from "@tanstack/react-query";
import { FileCheck2, FileWarning } from "lucide-react";
import { useState } from "react";
import { api, type Integrity } from "@/lib/api";
import { cn, words } from "@/lib/format";
import { Button, ErrorNote, Select } from "./ui";

/** Verify one run's hash chain, or see how a tampered copy would look. */
export function IntegrityCheck({ runId }: { runId: string }) {
  const [simulate, setSimulate] = useState("modify");
  const check = useMutation({
    mutationFn: (kind: string | null) => api.post<Integrity>("/recorder/verify-integrity", { run_id: runId, simulate: kind }),
  });
  const result = check.data;
  const run = result?.results[0];
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="secondary" size="sm" busy={check.isPending && check.variables === null} onClick={() => check.mutate(null)}>
          Verify integrity
        </Button>
        <span className="text-sm text-muted">or test it on a copy:</span>
        <Select aria-label="Kind of tampering" className="h-8 w-auto" value={simulate} onChange={(e) => setSimulate(e.target.value)}>
          <option value="modify">Change a decision</option>
          <option value="delete">Delete an event</option>
          <option value="reorder">Swap two events</option>
          <option value="truncate">Remove the last event</option>
        </Select>
        <Button variant="ghost" size="sm" onClick={() => check.mutate(simulate)}>
          Simulate tampering
        </Button>
      </div>
      {check.error && <ErrorNote error={check.error} />}
      {result && run && (
        <div role="status" className={cn("rounded-md px-4 py-3 text-sm", result.valid ? "bg-allow-soft text-allow" : "bg-block-soft text-block")}>
          <p className="flex items-center gap-2 font-medium">
            {result.valid ? <FileCheck2 className="size-4" /> : <FileWarning className="size-4" />}
            {result.valid ? `All ${run.events_checked} events are intact.` : result.simulated ? "The tampered copy was caught." : "This record has been changed."}
          </p>
          {run.problems.length > 0 && (
            <ul className="mt-2 list-disc space-y-0.5 pl-5">
              {run.problems.slice(0, 6).map((problem, index) => (
                <li key={index}>
                  {problem.seq ? `Event ${problem.seq}: ` : ""}
                  {words(problem.type)}. {problem.detail}
                </li>
              ))}
            </ul>
          )}
          {result.simulated && <p className="mt-2">Only a copy in memory was altered. The stored record was not touched.</p>}
        </div>
      )}
    </div>
  );
}
