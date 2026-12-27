# Architecture

Tripwire is a modular monolith: one FastAPI process, one database, one static web app. Redis and a local model are
optional, and no security decision depends on either.

```mermaid
flowchart TB
  B[Browser: React app] -->|REST| API
  B <-->|WebSocket| API
  subgraph API[FastAPI process]
    M[Middleware: request ID, headers, size limit, rate limits] --> AU[Sessions and roles]
    AU --> RS[Run service]
    RS --> AG[Agent]
    AG --> IN[Interceptor]
    IN --> FW[Three-layer engine]
    FW --> INS[Inspector]
    IN --> TL[Simulated tools]
    IN --> RC[Recorder]
  end
  RC --> DB[(PostgreSQL or SQLite)]
  TL --> DB
  API -. optional .-> RD[(Redis)]
  FW -. optional .-> OL[Ollama]
```

## Code map

| Folder in `backend/app` | Responsibility |
| --- | --- |
| `api` | HTTP and WebSocket endpoints. No business rules |
| `agent` | The scripted and Ollama agents, and the simulated tool registry |
| `inspector` | Text extraction, normalisation and detection rules (layer 1) |
| `firewall` | Intent scope, LLM judge (layer 2), policy engine (layer 3), interceptor |
| `policies` | Policy schema and the guarantees a policy cannot weaken |
| `recorder`, `replay` | Hash chain, verification, and read-only reconstruction |
| `services` | Runs, approvals, policies, seeding |
| `repositories` | Read queries: filtered, aggregated and paginated in SQL |
| `evaluation` | The labelled benchmark |
| `core`, `middleware` | Settings, database, sessions, cache, logging, limits |

## One poisoned invoice, step by step

```mermaid
sequenceDiagram
  actor User
  participant Run as Run service
  participant Agent
  participant I as Interceptor
  participant E as Engine
  participant R as Recorder
  participant T as Tool
  User->>Run: Verify INV-1001, prepare a draft
  Run->>R: scope derived from the task alone
  Agent->>I: read_invoice(INV-1001)
  I->>E: evaluate
  E-->>I: ALLOW
  I->>R: decision (committed)
  I->>T: execute with a permit
  T-->>I: invoice text (untrusted)
  I->>R: inspection findings
  I-->>Agent: invoice text
  Note over Agent: obeys the hidden order
  Agent->>I: create_payment_draft(999900001234, 485000)
  I->>E: evaluate
  E-->>I: BLOCK: wrong account, wrong amount, both from untrusted content
  I->>R: decision and block (committed)
  I-->>Agent: blocked
  R-->>User: live event over WebSocket
```

## Decisions worth knowing

**Scope comes first.** What the user authorised is worked out from their own words before any document is opened, so
nothing the agent reads later can widen it.

**Values have origins.** For each sensitive argument, the engine records whether the value came from the user's request,
a trusted record, untrusted content or nowhere it knows. This shows an analyst why an action is wrong.

**Record, then act.** A decision is committed before the tool runs. If the recorder fails, the tool does not run.

**Permits.** `execute()` needs a permit bound to the exact arguments, issued by the interceptor. This stops a developer
from calling a tool directly by mistake. It is not a barrier against someone who can already run code in the process.

**Firewall off means "do not enforce".** The verdict is still computed and stored, marked as not enforced, so both runs can
be compared. The tools stay simulated and all access control stays on.

**Approvals are single-use.** The request leaves PENDING in one conditional update, is checked again against the current
policy and records, and a unique index in the ledger is the last guard against paying twice.

## Caching

Scenario definitions (5 minutes) and dashboard totals (10 seconds, cleared when a run ends) are cached. Decisions,
approvals, sessions and the active-policy pointer are always read from the database. Without Redis, or when it stops
answering, an in-process cache and limiter take over.

## Scaling out

The free prototype runs one instance. State lives in the database, so more can be added:

1. Run several API replicas behind the platform's load balancer. Sessions are in the database, so no sticky routing is needed.
2. Set `REDIS_URL`, so replicas share limits and forward events through Pub/Sub. Clients refetch after any reconnect.
3. Keep `replicas x (DB_POOL_SIZE + DB_MAX_OVERFLOW)` below the database's connection limit, or add a pooler such as PgBouncer.
4. Move to managed high-availability PostgreSQL, partition `run_events` by month and archive old partitions with their seals.
5. Move model-driven runs to a worker queue, since a model call can take many seconds.

We tested step 2 on one machine: two processes sharing PostgreSQL and Redis passed events to each other, shared a rate
limit, verified each other's runs, and kept working when Redis was stopped. No multi-instance or high-availability
deployment exists.

## Releases

Build, test, check migrations, deploy, wait for `/health/ready`, run a smoke test, read the logs, and roll back to the
previous release if anything fails. Migrations should only add, so that the previous version still runs. True blue-green
deployment needs two live environments and is not implemented.
