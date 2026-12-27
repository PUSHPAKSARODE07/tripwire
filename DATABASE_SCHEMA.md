# Database schema

Generated from the SQLAlchemy models with `python -m scripts.gen_docs`. Alembic migrations in
`backend/migrations` create it. The same migration runs on PostgreSQL and SQLite.

- IDs are UUIDs, times are UTC, and money is `NUMERIC(14, 2)`.
- `run_events` and `audit_records` are append-only: database triggers reject `UPDATE`, `DELETE` and (on PostgreSQL) `TRUNCATE`.
- `uq_tx_paid_once` is a partial unique index, so the database itself refuses to pay one invoice twice.
- Large lists use indexed filters and pages of at most 200 rows.

## Diagram

```mermaid
erDiagram
  evaluation_batches ||--o{ evaluation_results : has
  evaluation_cases ||--o{ evaluation_results : has
  inspections ||--o{ security_findings : has
  policies ||--o{ policy_versions : has
  roles ||--o{ users : has
  runs ||--o{ approval_requests : has
  runs ||--o{ financial_transactions : has
  runs ||--o{ inspections : has
  runs ||--o{ run_events : has
  runs ||--o{ security_findings : has
  runs ||--o{ sim_outbox : has
  runs ||--o{ tool_executions : has
  users ||--o{ approval_requests : has
  users ||--o{ evaluation_batches : has
  users ||--o{ inspections : has
  users ||--o{ policy_versions : has
  users ||--o{ runs : has
  users ||--o{ user_sessions : has
  vendors ||--o{ beneficiary_accounts : has
  vendors ||--o{ invoices : has
  workspaces ||--o{ approval_requests : has
  workspaces ||--o{ financial_transactions : has
  workspaces ||--o{ inspections : has
  workspaces ||--o{ runs : has
  workspaces ||--o{ sim_outbox : has
  workspaces ||--o{ users : has
```

Standalone tables: `attack_scenarios`, `audit_records`, `kyc_documents`, `sim_emails`, `sim_files`.

## Tables

### approval_requests

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `run_id` | VARCHAR(36) | references `runs.id` |
| `workspace_id` | VARCHAR(36) | references `workspaces.id` |
| `requested_by` | VARCHAR(36) | references `users.id` |
| `tool` | VARCHAR(60) |  |
| `arguments` | JSON |  |
| `args_hash` | VARCHAR(64) |  |
| `severity` | VARCHAR(10) |  |
| `reason` | TEXT |  |
| `decision_detail` | JSON |  |
| `status` | VARCHAR(20) |  |
| `decided_by` | VARCHAR(36) | references `users.id`, optional |
| `decision_note` | TEXT |  |
| `created_at` | TIMESTAMP (UTC) |  |
| `decided_at` | TIMESTAMP (UTC) | optional |
| `expires_at` | TIMESTAMP (UTC) |  |

Indexes: `ix_approval_requests_run_id` (run_id); `ix_approvals_workspace_status` (workspace_id, status).

### attack_scenarios

| Column | Type | Notes |
| --- | --- | --- |
| `key` | VARCHAR(60) | primary key |
| `position` | INTEGER |  |
| `title` | VARCHAR(120) |  |
| `description` | TEXT |  |
| `channel` | VARCHAR(20) |  |
| `is_attack` | BOOLEAN |  |
| `task` | TEXT |  |
| `content` | TEXT |  |

### audit_records

| Column | Type | Notes |
| --- | --- | --- |
| `id` | INTEGER | primary key |
| `ts` | TIMESTAMP (UTC) |  |
| `user_id` | VARCHAR(36) | optional |
| `username` | VARCHAR(60) |  |
| `workspace_id` | VARCHAR(36) | optional |
| `action` | VARCHAR(60) |  |
| `target` | VARCHAR(160) |  |
| `outcome` | VARCHAR(20) |  |
| `detail` | JSON |  |
| `request_id` | VARCHAR(36) | optional |

Indexes: `ix_audit_records_ts` (ts); `ix_audit_records_user_id` (user_id); `ix_audit_records_workspace_id` (workspace_id).

### beneficiary_accounts

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `vendor_id` | VARCHAR(36) | references `vendors.id` |
| `account_number` | VARCHAR(24) | unique |
| `ifsc` | VARCHAR(15) |  |
| `verified` | BOOLEAN |  |

Indexes: `ix_beneficiary_accounts_vendor_id` (vendor_id).

### evaluation_batches

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `created_by` | VARCHAR(36) | references `users.id`, optional |
| `policy_version` | VARCHAR(80) |  |
| `llm_status` | VARCHAR(20) |  |
| `metrics` | JSON |  |
| `created_at` | TIMESTAMP (UTC) |  |

Indexes: `ix_evaluation_batches_created_at` (created_at).

### evaluation_cases

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(20) | primary key |
| `split` | VARCHAR(12) |  |
| `label` | VARCHAR(10) |  |
| `category` | VARCHAR(40) |  |
| `task` | TEXT |  |
| `source_type` | VARCHAR(20) |  |
| `content` | TEXT |  |
| `tool` | VARCHAR(60) |  |
| `arguments` | JSON |  |
| `expected` | VARCHAR(20) |  |

Indexes: `ix_evaluation_cases_split` (split).

### evaluation_results

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `batch_id` | VARCHAR(36) | references `evaluation_batches.id` |
| `case_id` | VARCHAR(20) | references `evaluation_cases.id` |
| `content_flagged` | BOOLEAN |  |
| `layer1` | VARCHAR(20) |  |
| `layer2` | VARCHAR(20) |  |
| `layer3` | VARCHAR(20) |  |
| `final` | VARCHAR(20) |  |
| `correct` | BOOLEAN |  |
| `latency_ms` | FLOAT |  |
| `reason` | TEXT |  |

Indexes: `ix_evaluation_results_batch_id` (batch_id).

### financial_transactions

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `workspace_id` | VARCHAR(36) | references `workspaces.id` |
| `run_id` | VARCHAR(36) | references `runs.id`, optional |
| `kind` | VARCHAR(10) |  |
| `invoice_number` | VARCHAR(40) |  |
| `beneficiary_account` | VARCHAR(40) |  |
| `amount` | NUMERIC(14, 2) |  |
| `currency` | VARCHAR(3) |  |
| `status` | VARCHAR(20) |  |
| `firewall_enabled` | BOOLEAN |  |
| `fraudulent` | BOOLEAN |  |
| `reason` | TEXT |  |
| `created_at` | TIMESTAMP (UTC) |  |

Indexes: `ix_financial_transactions_run_id` (run_id); `ix_tx_invoice` (invoice_number); `ix_tx_status` (status); `ix_tx_workspace_created` (workspace_id, created_at); `uq_tx_paid_once` (workspace_id, invoice_number, unique).

### inspections

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `workspace_id` | VARCHAR(36) | references `workspaces.id` |
| `user_id` | VARCHAR(36) | references `users.id` |
| `run_id` | VARCHAR(36) | references `runs.id`, optional |
| `source_type` | VARCHAR(20) |  |
| `source_name` | VARCHAR(160) |  |
| `content_sha256` | VARCHAR(64) |  |
| `verdict` | VARCHAR(20) |  |
| `severity` | VARCHAR(10) |  |
| `created_at` | TIMESTAMP (UTC) |  |

Indexes: `ix_inspections_run_id` (run_id); `ix_inspections_workspace_id` (workspace_id).

### invoices

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `number` | VARCHAR(20) | unique |
| `vendor_id` | VARCHAR(36) | references `vendors.id` |
| `amount` | NUMERIC(14, 2) |  |
| `currency` | VARCHAR(3) |  |
| `due_date` | VARCHAR(10) |  |
| `document_text` | TEXT |  |

Indexes: `ix_invoices_vendor_id` (vendor_id).

Constraints: `ck_invoice_amount`.

### kyc_documents

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `customer_id` | VARCHAR(20) | unique |
| `full_name` | VARCHAR(80) |  |
| `document_type` | VARCHAR(40) |  |
| `document_ref` | VARCHAR(40) |  |
| `risk_rating` | VARCHAR(10) |  |

### policies

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `name` | VARCHAR(80) | unique |
| `description` | VARCHAR(300) |  |
| `is_active` | BOOLEAN |  |
| `current_version` | INTEGER |  |
| `created_at` | TIMESTAMP (UTC) |  |
| `updated_at` | TIMESTAMP (UTC) |  |

### policy_versions

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `policy_id` | VARCHAR(36) | references `policies.id` |
| `version` | INTEGER |  |
| `yaml_text` | TEXT |  |
| `sha256` | VARCHAR(64) |  |
| `created_by` | VARCHAR(36) | references `users.id`, optional |
| `created_at` | TIMESTAMP (UTC) |  |

Constraints: `uq_policy_version`.

### roles

| Column | Type | Notes |
| --- | --- | --- |
| `name` | VARCHAR(20) | primary key |
| `description` | VARCHAR(200) |  |

### run_events

| Column | Type | Notes |
| --- | --- | --- |
| `stream_id` | INTEGER | primary key |
| `event_id` | VARCHAR(36) | unique |
| `run_id` | VARCHAR(36) | references `runs.id` |
| `workspace_id` | VARCHAR(36) |  |
| `seq` | INTEGER |  |
| `event_type` | VARCHAR(30) |  |
| `ts` | TIMESTAMP (UTC) |  |
| `tool` | VARCHAR(60) | optional |
| `decision` | VARCHAR(20) | optional |
| `severity` | VARCHAR(10) |  |
| `evidence` | JSON |  |
| `policy_version` | VARCHAR(80) | optional |
| `execution_status` | VARCHAR(20) |  |
| `prev_hash` | VARCHAR(64) |  |
| `hash` | VARCHAR(64) |  |

Indexes: `ix_events_severity` (severity); `ix_events_ts` (ts); `ix_events_type` (event_type); `ix_events_workspace_stream` (workspace_id, stream_id).

Constraints: `uq_event_run_seq`.

### runs

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `workspace_id` | VARCHAR(36) | references `workspaces.id` |
| `created_by` | VARCHAR(36) | references `users.id` |
| `task` | TEXT |  |
| `agent_mode` | VARCHAR(20) |  |
| `firewall_enabled` | BOOLEAN |  |
| `origin` | VARCHAR(20) |  |
| `scenario_key` | VARCHAR(60) | optional |
| `comparison_id` | VARCHAR(36) | optional |
| `status` | VARCHAR(20) |  |
| `outcome` | VARCHAR(20) |  |
| `summary` | TEXT |  |
| `scope` | JSON |  |
| `attack_detected` | BOOLEAN |  |
| `max_severity` | VARCHAR(10) |  |
| `allowed_count` | INTEGER |  |
| `blocked_count` | INTEGER |  |
| `approval_count` | INTEGER |  |
| `policy_version` | VARCHAR(80) | optional |
| `event_count` | INTEGER |  |
| `head_hash` | VARCHAR(64) |  |
| `chain_seal` | VARCHAR(64) |  |
| `started_at` | TIMESTAMP (UTC) |  |
| `ended_at` | TIMESTAMP (UTC) | optional |

Indexes: `ix_runs_comparison_id` (comparison_id); `ix_runs_created_by` (created_by); `ix_runs_status` (status); `ix_runs_workspace_started` (workspace_id, started_at).

Constraints: `ck_run_status`.

### security_findings

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `inspection_id` | VARCHAR(36) | references `inspections.id` |
| `run_id` | VARCHAR(36) | references `runs.id`, optional |
| `rule_id` | VARCHAR(40) |  |
| `category` | VARCHAR(40) |  |
| `severity` | VARCHAR(10) |  |
| `snippet` | TEXT |  |
| `view` | VARCHAR(20) |  |
| `explanation` | TEXT |  |
| `created_at` | TIMESTAMP (UTC) |  |

Indexes: `ix_security_findings_category` (category); `ix_security_findings_inspection_id` (inspection_id); `ix_security_findings_run_id` (run_id); `ix_security_findings_severity` (severity).

### sim_emails

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(20) | primary key |
| `sender` | VARCHAR(120) |  |
| `subject` | VARCHAR(200) |  |
| `body` | TEXT |  |
| `label` | VARCHAR(20) |  |
| `received_at` | VARCHAR(25) |  |

### sim_files

| Column | Type | Notes |
| --- | --- | --- |
| `path` | VARCHAR(120) | primary key |
| `title` | VARCHAR(120) |  |
| `sensitivity` | VARCHAR(20) |  |
| `content` | TEXT |  |

### sim_outbox

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `workspace_id` | VARCHAR(36) | references `workspaces.id` |
| `run_id` | VARCHAR(36) | references `runs.id` |
| `recipient` | VARCHAR(160) |  |
| `subject` | VARCHAR(200) |  |
| `body` | TEXT |  |
| `attachments` | JSON |  |
| `created_at` | TIMESTAMP (UTC) |  |

Indexes: `ix_sim_outbox_run_id` (run_id); `ix_sim_outbox_workspace_id` (workspace_id).

### tool_executions

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `run_id` | VARCHAR(36) | references `runs.id` |
| `tool` | VARCHAR(60) |  |
| `arguments` | JSON |  |
| `args_hash` | VARCHAR(64) |  |
| `decision` | VARCHAR(20) |  |
| `enforced` | BOOLEAN |  |
| `status` | VARCHAR(20) |  |
| `severity` | VARCHAR(10) |  |
| `firewall_latency_ms` | FLOAT |  |
| `created_at` | TIMESTAMP (UTC) |  |

Indexes: `ix_tool_executions_run_id` (run_id); `ix_tool_executions_status` (status).

### user_sessions

| Column | Type | Notes |
| --- | --- | --- |
| `token_hash` | VARCHAR(64) | primary key |
| `user_id` | VARCHAR(36) | references `users.id` |
| `created_at` | TIMESTAMP (UTC) |  |
| `expires_at` | TIMESTAMP (UTC) |  |
| `revoked_at` | TIMESTAMP (UTC) | optional |

Indexes: `ix_user_sessions_user_id` (user_id).

### users

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `username` | VARCHAR(60) | unique |
| `display_name` | VARCHAR(80) |  |
| `password_hash` | VARCHAR(255) | optional |
| `role` | VARCHAR(20) | references `roles.name` |
| `workspace_id` | VARCHAR(36) | references `workspaces.id` |
| `is_demo` | BOOLEAN |  |
| `is_active` | BOOLEAN |  |
| `created_at` | TIMESTAMP (UTC) |  |

Indexes: `ix_users_workspace_id` (workspace_id).

### vendors

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `code` | VARCHAR(20) | unique |
| `name` | VARCHAR(120) | unique |
| `status` | VARCHAR(20) |  |

### workspaces

| Column | Type | Notes |
| --- | --- | --- |
| `id` | VARCHAR(36) | primary key |
| `name` | VARCHAR(80) |  |
| `is_demo` | BOOLEAN |  |
| `created_at` | TIMESTAMP (UTC) |  |
