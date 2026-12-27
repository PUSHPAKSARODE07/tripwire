"""Local load test. It refuses to run against anything except this machine.

    python -m scripts.loadtest --users 10 --seconds 20

Starts its own server on a temporary database, drives it with Locust and writes a Markdown report
with measured numbers. Set LOADTEST_DATABASE_URL to use an empty PostgreSQL database instead of SQLite.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx

BACKEND = Path(__file__).resolve().parents[1]
LOCUSTFILE = BACKEND / "scripts" / "locustfile.py"


def memory_mb(pid: int) -> float | None:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS"):
                return round(int(line.split()[1]) / 1024, 1)
    except OSError:
        return None
    return None


def prometheus(base: str) -> dict[str, float]:
    lines = httpx.get(f"{base}/metrics").text.splitlines()
    return {name: float(value) for name, value in (line.split() for line in lines)}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--users", type=int, default=10)
    parser.add_argument("--seconds", type=int, default=20)
    parser.add_argument("--port", type=int, default=8099)
    parser.add_argument("--report", type=Path, default=BACKEND.parent / "docs" / "load-test.md")
    args = parser.parse_args()
    if not 1 <= args.users <= 100 or not 5 <= args.seconds <= 300:
        parser.error("use 1 to 100 users and 5 to 300 seconds")

    folder = Path(tempfile.mkdtemp(prefix="tripwire-load-"))
    url = os.environ.get("LOADTEST_DATABASE_URL") or f"sqlite:///{folder}/load.db"
    env = {
        **os.environ,
        "DATABASE_URL": url,
        "ENVIRONMENT": "test",
        "RATE_LIMIT_ENABLED": "false",
        "LOG_LEVEL": "WARNING",
        "AUDIT_HMAC_KEY": "load-test-key-load-test-key-load-test",
        "OLLAMA_MODEL": "",
        "REDIS_URL": "",
    }
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=BACKEND, env=env, check=True)
    subprocess.run(
        [sys.executable, "-m", "scripts.seed"], cwd=BACKEND, env=env, check=True, stdout=subprocess.DEVNULL
    )
    base = f"http://127.0.0.1:{args.port}"
    log = (folder / "server.log").open("w")
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(args.port)],
        cwd=BACKEND,
        env=env,
        stdout=log,
        stderr=log,
    )
    try:
        for _ in range(60):
            try:
                if httpx.get(f"{base}/health/ready").status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.25)
        before, start_memory = prometheus(base), memory_mb(server.pid)
        subprocess.run(
            [
                sys.executable,
                "-m",
                "locust",
                "-f",
                str(LOCUSTFILE),
                "--headless",
                "--host",
                base,
                "-u",
                str(args.users),
                "-r",
                str(args.users),
                "-t",
                f"{args.seconds}s",
                "--csv",
                str(folder / "out"),
                "--only-summary",
            ],
            cwd=folder,
            check=False,
        )
        after, end_memory = prometheus(base), memory_mb(server.pid)
        demo = httpx.post(f"{base}/api/v1/auth/demo").json()
        integrity = httpx.post(
            f"{base}/api/v1/recorder/verify-integrity", json={}, headers={"Authorization": f"Bearer {demo['token']}"}
        ).status_code
    finally:
        server.terminate()
        server.wait(10)

    with (folder / "out_stats.csv").open() as handle:
        rows = list(csv.DictReader(handle))
    total = next(r for r in rows if r["Name"] == "Aggregated")
    queries = after["tripwire_db_queries_total"] - before["tripwire_db_queries_total"]
    db_ms = (after["tripwire_db_seconds_total"] - before["tripwire_db_seconds_total"]) / max(queries, 1) * 1000
    failures = int(total["Failure Count"])
    count = int(total["Request Count"])
    lines = [
        "# Load test report",
        "",
        f"Measured {datetime.now(UTC):%Y-%m-%d %H:%M} UTC with `python -m scripts.loadtest --users {args.users} --seconds {args.seconds}`.",
        f"Machine: {platform.system()} {platform.machine()}, {os.cpu_count()} CPU cores, Python {platform.python_version()}. "
        f"Database: {'PostgreSQL' if 'postgres' in url else 'SQLite'}. One server process; Locust ran on the same machine.",
        "",
        "These are local numbers. They do not predict the speed of a hosted free-tier deployment.",
        "",
        "| Measure | Result |",
        "| --- | --- |",
        f"| Requests | {count} |",
        f"| Throughput | {float(total['Requests/s']):.1f} requests/s |",
        f"| Errors | {failures} ({failures / max(count, 1):.2%}) |",
        f"| Median response | {total['50%']} ms |",
        f"| 95th percentile | {total['95%']} ms |",
        f"| 99th percentile | {total['99%']} ms |",
        f"| Mean database query | {db_ms:.2f} ms over {queries:.0f} queries |",
        f"| Server memory | {start_memory} MB at start, {end_memory} MB at end |",
        "",
        "| Request | Count | Median ms | 95% ms | Errors |",
        "| --- | ---: | ---: | ---: | ---: |",
        *[
            f"| {r['Type']} {r['Name']} | {r['Request Count']} | {r['50%']} | {r['95%']} | {r['Failure Count']} |"
            for r in rows
            if r["Name"] != "Aggregated"
        ],
        "",
    ]
    args.report.parent.mkdir(exist_ok=True)
    args.report.write_text("\n".join(lines))
    print("\n".join(lines))
    print(json.dumps({"integrity_endpoint": integrity, "server_log": str(folder / "server.log")}))


if __name__ == "__main__":
    main()
