# Load test report

Measured 2026-12-27 07:48 UTC with `python -m scripts.loadtest --users 10 --seconds 20`.
Machine: Linux x86_64, 2 CPU cores, Python 3.13.18. Database: PostgreSQL. One server process; Locust ran on the same machine.

These are local numbers. They do not predict the speed of a hosted free-tier deployment.

| Measure | Result |
| --- | --- |
| Requests | 746 |
| Throughput | 37.3 requests/s |
| Errors | 0 (0.00%) |
| Median response | 10 ms |
| 95th percentile | 120 ms |
| 99th percentile | 160 ms |
| Mean database query | 0.76 ms over 9724 queries |
| Server memory | 121.7 MB at start, 127.7 MB at end |

| Request | Count | Median ms | 95% ms | Errors |
| --- | ---: | ---: | ---: | ---: |
| POST /api/v1/attack-lab/run | 86 | 120 | 170 | 0 |
| POST /api/v1/auth/demo | 10 | 65 | 108 | 0 |
| GET /api/v1/dashboard/summary | 210 | 8 | 21 | 0 |
| POST /api/v1/firewall/evaluate | 128 | 10 | 25 | 0 |
| GET /api/v1/recorder/events?limit=50 | 124 | 11 | 21 | 0 |
| GET /api/v1/runs?limit=20 | 188 | 8 | 20 | 0 |
