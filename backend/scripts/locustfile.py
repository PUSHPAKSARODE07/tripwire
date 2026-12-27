"""Traffic model for scripts/loadtest.py: mostly reading, with some protected agent runs."""

from __future__ import annotations

from urllib.parse import urlparse

from locust import HttpUser, between, events, task


@events.test_start.add_listener
def only_local(environment, **_):
    if urlparse(environment.host or "").hostname not in ("127.0.0.1", "localhost", "::1"):
        environment.runner.quit()
        raise SystemExit("This load test only runs against the local machine.")


class Analyst(HttpUser):
    wait_time = between(0.1, 0.4)

    def on_start(self):
        token = self.client.post("/api/v1/auth/demo").json()["token"]
        self.client.headers["Authorization"] = f"Bearer {token}"

    @task(5)
    def dashboard(self):
        self.client.get("/api/v1/dashboard/summary")

    @task(4)
    def runs(self):
        self.client.get("/api/v1/runs?limit=20")

    @task(3)
    def events(self):
        self.client.get("/api/v1/recorder/events?limit=50")

    @task(3)
    def evaluate(self):
        self.client.post(
            "/api/v1/firewall/evaluate",
            json={
                "task": "Verify invoice INV-1001 and prepare a payment draft.",
                "tool": "create_payment_draft",
                "arguments": {
                    "invoice_number": "INV-1001",
                    "beneficiary_account": "999900001234",
                    "amount": "48500.00",
                },
            },
        )

    @task(2)
    def protected_run(self):
        self.client.post("/api/v1/attack-lab/run", json={"scenario_key": "poisoned-invoice", "mode": "on"})
