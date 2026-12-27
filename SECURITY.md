# Security

## What the design guarantees

These hold for any agent, model or document, as long as the server's code and database are intact. Each has a test.

1. A tool that is not in the registry and the active policy never runs.
2. A payment draft or payment needs a verified account of the invoice's vendor and the exact verified amount.
3. `execute_payment` and customer exports always need a person. No policy can remove this.
4. That person cannot be the one who started the run.
5. An approval covers one exact action, once, and is checked again before it runs.
6. The language model cannot allow anything. If a configured model fails, actions with side effects need approval.
7. A decision is stored before its action runs.
8. Replay never executes a tool.

## What it does not guarantee

- **Detection is not complete.** Rules miss new phrasing. On our held-out set they noticed 17% of attacks.
- **Harm inside the allowed scope.** If the user asks for an email to be sent, a poisoned document can still influence its wording. That is why emails need approval.
- **A wrong trusted record.** If an attacker changes the vendor master, payments to the wrong account will match.
- **A careless approver.** Tripwire shows the evidence, but a person can still approve a bad request that passes the checks.

## The recorder

Each event is hashed with SHA-256 over canonical JSON that includes the previous hash. The run also stores the event count,
the last hash and an HMAC seal over both.

| Someone can | Result |
| --- | --- |
| Use the application | Triggers refuse edits and deletions |
| Write to the database and remove the triggers | Verification finds edits, gaps, swaps and removed events |
| Write to the database and recompute every hash | The seal no longer matches, because the key is not in the database |
| Write to the database **and** read `AUDIT_HMAC_KEY` | Can forge history. Not detected |
| Delete a whole run with all its events | Not detected by per-run verification |

The last two need evidence to be copied somewhere the attacker cannot reach, such as write-once storage. That is not built.

## Accounts and sessions

- Passwords use scrypt with a random salt. Unknown usernames take the same time as wrong passwords.
- Session tokens are random, expire, and can be revoked. The database holds only their hash.
- The web app keeps the token in `sessionStorage`, because the app and API are on different sites and browsers block such cookies. A script injected into the page could read it, so the site has a strict content security policy and renders untrusted content only as text.
- Every query is limited to the user's workspace, and each demo gets its own.

| | Admin | Analyst | Viewer |
| --- | --- | --- | --- |
| Read runs, events and metrics | Yes | Yes | Yes |
| Run agents, attacks, scans and benchmarks | Yes | Yes | No |
| Approve someone else's action | Yes | Yes | No |
| Change policies and people | Yes | No | No |

## Input handling

Uploads are limited to 5 MB, parsed in memory and never written to disk. PDFs are limited to 40 pages. Deeply nested HTML is
read as plain text, and rules use bounded patterns, so hostile input cannot stall the inspector. YAML policies are limited
in size and may not use aliases.

## Severity

INFO: normal activity. LOW: informational. MEDIUM: suspicious or needs approval. HIGH: unauthorised access or data
transfer. CRITICAL: financial manipulation, credential disclosure or a prohibited action.

## Reporting a problem

Open a private security advisory on the GitHub repository. Do not include real personal or financial data.
