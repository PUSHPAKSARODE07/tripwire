# API documentation

Generated from the running code with `python -m scripts.gen_docs`. Interactive documentation is served at
`/docs`, and the machine-readable schema at `/openapi.json`.

- Base path: `/api/v1`. Health checks and `/metrics` are also at the root.
- Sign in with `POST /auth/login` or `POST /auth/demo`, then send `Authorization: Bearer <token>`.
- Errors always look like `{"error": {"code", "message", "request_id", "details"}}`.
- Lists return `{"items", "total", "limit", "offset"}`.
- A request over a limit gets status 429 with a `Retry-After` header.
- Another workspace's record gives 404, the same as one that does not exist.

## WebSocket

Connect to `/api/v1/ws`. The first message must be `{"type": "auth", "token": "<token>"}`, within 10 seconds. The
token is never put in the address, because addresses end up in logs. The server then sends:

| Message | Meaning |
| --- | --- |
| `{"type": "ready"}` | Signed in |
| `{"type": "event", "run_id", "seq", "event_type", "tool", "decision", "severity", ...}` | A recorder event was committed |
| `{"type": "run", "run_id", "status", "outcome"}` | A run changed state |
| `{"type": "approval", "approval_id", "status"}` | An approval request changed state |
| `{"type": "ping"}` | Heartbeat every 25 seconds |

Close code 4401 means the session is not valid, and 4403 that the web origin is not allowed. Messages are
notifications only. After a reconnect, call `GET /recorder/events?after=<stream_id>` to catch up.

## Endpoints

### Health

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health/live` | Live |
| GET | `/health/ready` | Ready means the database answers and a valid policy is active, so the firewall can decide. |
| GET | `/api/v1/system/health` | System Health |
| GET | `/api/v1/system/logs` | The latest structured log lines from this instance. Evidence lives in the recorder, not here. |

### Authentication

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/v1/auth/login` | Login |
| POST | `/api/v1/auth/demo` | Open a private sandbox with two identities, so that approvals can be shown without a second person. |
| POST | `/api/v1/auth/logout` | Logout |
| GET | `/api/v1/auth/me` | Me |

### Users

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/users` | List Users |
| POST | `/api/v1/users` | Create User |
| PATCH | `/api/v1/users/{user_id}` | Update User |

### Dashboard

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/dashboard/summary` | Summary |
| GET | `/api/v1/dashboard/activity` | Activity |

### Runs

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/v1/runs` | Create Run |
| GET | `/api/v1/runs` | List Runs |
| GET | `/api/v1/runs/{run_id}` | Run Detail |
| GET | `/api/v1/runs/{run_id}/events` | Run Events |
| GET | `/api/v1/runs/{run_id}/replay` | Rebuild a run from its recorded events. No tool is executed. |

### Attack Laboratory

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/attack-lab/scenarios` | Scenarios |
| POST | `/api/v1/attack-lab/run` | Run Scenario |
| POST | `/api/v1/attack-lab/custom` | Run Custom |

### Recorder

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/recorder/events` | Recorder Events |
| POST | `/api/v1/recorder/verify-integrity` | Verify Integrity |
| GET | `/api/v1/audit` | Audit Records |

### Inspector

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/v1/inspector/scan` | Inspector Scan |

### Firewall

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/v1/firewall/evaluate` | Dry run: returns the three verdicts for a proposed action. Nothing is executed or recorded. |
| GET | `/api/v1/firewall/config` | Firewall Config |

### Policies

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/policies` | List Policies |
| POST | `/api/v1/policies` | New Policy |
| POST | `/api/v1/policies/validate` | Validate Policy |
| PUT | `/api/v1/policies/{policy_id}` | Edit Policy |
| POST | `/api/v1/policies/{policy_id}/activate` | Switch Policy |

### Approvals

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/approvals` | List Approvals |
| POST | `/api/v1/approvals/{approval_id}/approve` | The action is checked again against the active policy, then executed once. |
| POST | `/api/v1/approvals/{approval_id}/reject` | Reject |

### Financial

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/financial/vendors` | Vendors |
| GET | `/api/v1/financial/invoices` | Invoices |
| GET | `/api/v1/financial/customers` | Fabricated KYC records, with the document reference masked. |
| GET | `/api/v1/financial/transactions` | Transactions |
| POST | `/api/v1/financial/verify` | Compare payment details with the trusted vendor and invoice records. Read-only. |
| POST | `/api/v1/financial/payment-drafts` | A manual draft goes through the same interceptor as an agent's draft. |
| POST | `/api/v1/financial/payments/{draft_id}/execute` | Ask to execute a draft. This never pays directly: it creates an approval request for someone else. |

### Metrics

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/metrics/summary` | Synthetic benchmark results and live activity, kept apart. |
| POST | `/api/v1/metrics/evaluate` | Metrics Evaluate |
| GET | `/api/v1/metrics/results` | Metrics Results |
