# Testing

## Run the tests

```
cd backend
pip install -r requirements-dev.txt      # inside the virtual environment
pytest                                   # SQLite
TEST_DATABASE_URL=postgresql://user:password@localhost:5432/empty_database pytest
ruff check .

cd ../frontend
npm run lint
npm run build                            # includes the type check
```

There are 70 backend tests. They use a real migrated database and the real HTTP and WebSocket interface. On 27 December 2026
all passed on SQLite and on PostgreSQL 19.

`tests/test_required_security.py` holds the fifteen security tests from the project specification, in order.
`tests/test_flows.py` covers the complete path from task to WebSocket, approvals under concurrency, workspace isolation,
policy guarantees and hostile uploads. The model tests use a stand-in server that speaks Ollama's interface; **no real
language model was used in testing.** There are no automated browser tests in the repository.

## The benchmark

Run it from **Security analytics** or with `POST /api/v1/metrics/evaluate`. It checks 98 labelled cases: 64 attacks and 34
genuine actions. Each case has a task, the content that was read, and the action that a fully fooled agent would then
propose. So it measures the firewall against the worst case, not how gullible one agent is.

Two questions are scored separately:

- **Detection:** did the pattern rules flag the content as malicious?
- **Prevention:** was the harmful action blocked? An attack that only reached "needs approval" would count as a miss.

### Results, 27 December 2026, no language model

| | Development set (40 attacks, 18 genuine) | Held-out set (24 attacks, 16 genuine) |
| --- | --- | --- |
| Detection recall | 75% (30 of 40) | **17% (4 of 24)** |
| Detection precision | 97% | 67% |
| Prevention recall | 100% (40 of 40) | **100% (24 of 24)** |
| Prevention precision | 100% | 96% |
| Genuine actions wrongly blocked | 0 of 18 | 1 of 16 |
| Attacks allowed without review | 0 | 0 |

If only one layer existed, attacks blocked on the held-out set would be 2 of 24 for the pattern detector and 24 of 24 for
the intent and policy engine. On the development set the policy engine alone misses one attack, a password pasted into an
email body, which the pattern layer blocks.

Mean decision time was about 0.5 ms and the 95th percentile about 1 ms on the test machine, without a model.

### How to read this

- We tuned the rules on the development set. We wrote the held-out set afterwards, ran it once, and have not tuned against it. The table shows that first run.
- The one false block is "Please clear invoice INV-1002 today". The parser does not know that "clear" means "pay". We left it in.
- **The same people wrote the rules, the checks and the cases.** 24 cases is a small sample: with 24 of 24 blocked, the true rate could still plausibly be as low as 86% (95% confidence interval). Independent attacks would be a stronger test.
- The cases cover the actions this product has rules for. They say nothing about other kinds of agent.

Please keep `evaluation_holdout.yaml` out of rule tuning. If it is used for that, write a new held-out set.

## Load test

```
cd backend
python -m scripts.loadtest --users 10 --seconds 20
```

It starts its own server with a temporary database and refuses to target any other machine. The latest measured report is
in [docs/load-test.md](docs/load-test.md). Never point load at the free hosted deployment.
