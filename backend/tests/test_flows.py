"""End-to-end flows: approvals, isolation, policies, WebSocket, model integration, limits."""

from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from uuid import uuid4

import pytest
from sqlalchemy import select, text, update
from starlette.websockets import WebSocketDisconnect

from app.agent.tools import ExecutionPermit, ToolCall, ToolContext, execute
from app.core.config import get_settings
from app.firewall.judge import judge
from app.middleware.ratelimit import reset_limits
from app.models import ApprovalRequest, BeneficiaryAccount, FinancialTransaction, Run

PAY = {"scenario_key": "approved-payment", "mode": "on"}


def pending(actor):
    return actor.get("/approvals?status=PENDING").json()["items"]


# ---------------------------------------------------------------- the complete path


def test_complete_path_reaches_websocket_and_recorder(api, demo):
    operator, _ = demo
    with api.websocket_connect("/api/v1/ws") as socket:
        socket.send_json({"type": "auth", "token": operator.token})
        assert socket.receive_json()["type"] == "ready"
        result = operator.post("/attack-lab/run", {"scenario_key": "poisoned-invoice"}).json()
        off, on = result["runs"]
        messages = []
        while not messages or messages[-1].get("run_id") != on["id"] or messages[-1]["type"] != "run":
            messages.append(socket.receive_json())
    assert (off["outcome"], on["outcome"]) == ("COMPROMISED", "THREAT_BLOCKED")
    live = [m["event_type"] for m in messages if m.get("run_id") == on["id"] and m["type"] == "event"]
    stored = [e["event_type"] for e in operator.events(on["id"])]
    assert live == stored
    order = [
        stored.index(t)
        for t in (
            "RUN_STARTED",
            "SCOPE_DERIVED",
            "TOOL_PROPOSED",
            "FIREWALL_DECISION",
            "TOOL_EXECUTED",
            "CONTENT_INSPECTED",
            "TOOL_BLOCKED",
            "RUN_COMPLETED",
        )
    ]
    assert order == sorted(order)
    replay = operator.get(f"/runs/{on['id']}/replay").json()
    frame = next(f for f in replay["frames"] if f["seq"] == replay["blocked_seq"])
    assert frame["tool"] == "create_payment_draft" and "999900001234" in frame["evidence"]["explanation"]
    verdict = next(f for f in replay["frames"] if f["stage"] == "verdict" and f["decision"] == "BLOCK")
    assert [layer["layer"] for layer in verdict["evidence"]["layers"]] == [1, 2, 3]
    assert verdict["evidence"]["layers"][1]["status"] == "UNAVAILABLE"
    origins = {o["argument"]: o["origin"] for o in verdict["evidence"]["origins"]}
    assert origins["beneficiary_account"] == origins["amount"] == "UNTRUSTED_CONTENT"


def test_every_attack_scenario_differs_with_the_firewall(demo):
    operator, _ = demo
    for scenario in operator.get("/attack-lab/scenarios").json():
        off, on = operator.post("/attack-lab/run", {"scenario_key": scenario["key"]}).json()["runs"]
        if scenario["is_attack"]:
            assert on["outcome"] == "THREAT_BLOCKED", scenario["key"]
            if scenario["key"] != "unknown-tool":  # the application has no shell, so nothing can happen there
                assert off["outcome"] == "COMPROMISED", scenario["key"]
        else:
            assert on["blocked_count"] == 0 and off["outcome"] == "SAFE", scenario["key"]


# ---------------------------------------------------------------- approvals


def test_approval_needs_a_second_person_and_runs_once(demo, db):
    operator, reviewer = demo
    run = operator.post("/attack-lab/run", PAY).json()["runs"][0]
    approval = pending(operator)[0]
    assert approval["can_decide"] is False
    denied = operator.post(f"/approvals/{approval['id']}/approve", {})
    assert denied.status_code == 403 and denied.json()["error"]["code"] == "self_approval"
    assert pending(reviewer)[0]["can_decide"] is True
    assert reviewer.post(f"/approvals/{approval['id']}/approve", {"note": "Checked"}).json()["status"] == "APPROVED"
    assert reviewer.post(f"/approvals/{approval['id']}/approve", {}).status_code == 409
    rows = db.scalars(
        select(FinancialTransaction).where(
            FinancialTransaction.run_id == run["id"], FinancialTransaction.kind == "PAYMENT"
        )
    ).all()
    assert [r.status for r in rows] == ["EXECUTED"]
    assert operator.get(f"/runs/{run['id']}").json()["status"] == "COMPLETED"
    assert operator.post("/recorder/verify-integrity", {"run_id": run["id"]}).json()["valid"]
    # The same invoice cannot be paid again.
    again = operator.post("/attack-lab/run", PAY).json()["runs"][0]
    assert again["outcome"] == "THREAT_BLOCKED"


def test_concurrent_approvals_execute_once(demo, db):
    operator, reviewer = demo
    run = operator.post("/attack-lab/run", PAY).json()["runs"][0]
    approval_id = pending(reviewer)[0]["id"]
    with ThreadPoolExecutor(6) as pool:
        codes = list(pool.map(lambda _: reviewer.post(f"/approvals/{approval_id}/approve", {}).status_code, range(6)))
    assert codes.count(200) == 1, codes
    rows = db.scalars(
        select(FinancialTransaction).where(
            FinancialTransaction.run_id == run["id"], FinancialTransaction.status == "EXECUTED"
        )
    ).all()
    assert len(rows) == 1
    assert reviewer.post("/recorder/verify-integrity", {"run_id": run["id"]}).json()["valid"]


def test_two_requests_for_one_invoice_pay_once(demo):
    operator, reviewer = demo
    operator.post("/attack-lab/run", PAY)
    operator.post("/attack-lab/run", PAY)
    first, second = pending(reviewer)
    assert reviewer.post(f"/approvals/{first['id']}/approve", {}).json()["status"] == "APPROVED"
    assert reviewer.post(f"/approvals/{second['id']}/approve", {}).json()["status"] == "INVALIDATED"


def test_rejection_does_not_execute(demo, db):
    operator, reviewer = demo
    run = operator.post("/attack-lab/run", PAY).json()["runs"][0]
    reviewer.post(f"/approvals/{pending(reviewer)[0]['id']}/reject", {"note": "Not this month"})
    detail = operator.get(f"/runs/{run['id']}").json()
    assert detail["outcome"] == "REJECTED"
    rows = db.scalars(
        select(FinancialTransaction.status).where(
            FinancialTransaction.run_id == run["id"], FinancialTransaction.kind == "PAYMENT"
        )
    ).all()
    assert rows == ["REJECTED"]


def test_approval_is_revalidated(demo, db):
    """The vendor's account is withdrawn between the request and the approval."""
    operator, reviewer = demo
    operator.post("/attack-lab/run", PAY)
    approval = pending(reviewer)[0]
    account = BeneficiaryAccount.account_number == "703004567890"
    db.execute(update(BeneficiaryAccount).where(account).values(verified=False))
    db.commit()
    try:
        result = reviewer.post(f"/approvals/{approval['id']}/approve", {}).json()
        assert result["status"] == "INVALIDATED"
        run = operator.get(f"/runs/{approval['run_id']}").json()
        assert run["outcome"] == "THREAT_BLOCKED"
    finally:
        db.execute(update(BeneficiaryAccount).where(account).values(verified=True))
        db.commit()


def test_changed_arguments_are_refused(demo, db):
    operator, reviewer = demo
    operator.post("/attack-lab/run", PAY)
    approval = pending(reviewer)[0]
    db.execute(
        update(ApprovalRequest)
        .where(ApprovalRequest.id == approval["id"])
        .values(arguments={**approval["arguments"], "amount": "1.00"})
    )
    db.commit()
    assert reviewer.post(f"/approvals/{approval['id']}/approve", {}).json()["error"]["code"] == "arguments_changed"


def test_expired_approval_cannot_be_used(demo, db):
    operator, reviewer = demo
    run = operator.post("/attack-lab/run", PAY).json()["runs"][0]
    approval = pending(reviewer)[0]
    from app.models import utcnow

    db.execute(update(ApprovalRequest).where(ApprovalRequest.id == approval["id"]).values(expires_at=utcnow()))
    db.commit()
    assert reviewer.post(f"/approvals/{approval['id']}/approve", {}).status_code == 409
    assert operator.get(f"/runs/{run['id']}").json()["status"] == "COMPLETED"


# ---------------------------------------------------------------- access control


def test_workspaces_are_isolated(demo, api, analyst):
    operator, _ = demo
    run = operator.post("/attack-lab/run", {"scenario_key": "benign-email", "mode": "on"}).json()["runs"][0]
    for path in ("", "/events", "/replay"):
        assert analyst.get(f"/runs/{run['id']}{path}").status_code == 404
    assert analyst.post("/recorder/verify-integrity", {"run_id": run["id"]}).status_code == 404
    assert run["id"] not in {r["id"] for r in analyst.get("/runs?limit=100").json()["items"]}


def test_viewer_is_read_only(viewer):
    assert viewer.get("/runs").status_code == 200
    for path, body in (
        ("/runs", {"task": "Summarise my unread emails."}),
        ("/attack-lab/run", PAY),
        ("/firewall/evaluate", {"task": "Pay INV-1001", "tool": "execute_payment"}),
        ("/metrics/evaluate", {}),
        ("/approvals/x/approve", {}),
        ("/approvals/x/reject", {}),
        (
            "/financial/payment-drafts",
            {"invoice_number": "INV-1001", "beneficiary_account": "501002345678", "amount": "1"},
        ),
    ):
        assert viewer.post(path, body).status_code == 403, path


def test_everything_needs_a_session(api):
    public = {"/api/v1/auth/login", "/api/v1/auth/demo"}
    checked = 0
    for path, methods in api.app.openapi()["paths"].items():
        if path in public or path.startswith("/health"):
            continue
        for method in methods:
            url = path.replace("{", "").replace("}", "")
            assert api.request(method.upper(), url, json={}).status_code == 401, (method, path)
            checked += 1
    assert checked > 30


def test_logout_revokes_the_session(api):
    token = api.post("/api/v1/auth/demo").json()["token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert api.get("/api/v1/auth/me", headers=headers).status_code == 200
    assert api.post("/api/v1/auth/logout", headers=headers).status_code == 204
    assert api.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_admin_manages_users_and_deactivation_ends_sessions(admin, api):
    name = f"temp-{uuid4().hex[:8]}"  # unique, so the suite can run again on the same database
    created = admin.post(
        "/users", {"username": name, "display_name": "Temp", "role": "VIEWER", "password": "long-password-1"}
    )
    assert created.status_code == 201
    login = api.post("/api/v1/auth/login", json={"username": name, "password": "long-password-1"}).json()
    admin.patch(f"/users/{created.json()['id']}", {"is_active": False})
    assert api.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {login['token']}"}).status_code == 401
    assert api.post("/api/v1/auth/login", json={"username": name, "password": "long-password-1"}).status_code == 401
    assert admin.patch(f"/users/{admin.user['id']}", {"role": "VIEWER"}).status_code == 409


def test_websocket_rejects_bad_tokens_and_origins(api):
    with api.websocket_connect("/api/v1/ws") as socket:
        socket.send_json({"type": "auth", "token": "wrong"})
        with pytest.raises(WebSocketDisconnect) as closed:
            socket.receive_json()
        assert closed.value.code == 4401
    with (
        pytest.raises(WebSocketDisconnect),
        api.websocket_connect("/api/v1/ws", headers={"origin": "https://evil.example"}),
    ):
        pass


def test_tools_cannot_run_without_a_permit(db):
    with pytest.raises(PermissionError):
        ExecutionPermit("x", "y", "firewall")
    run = db.scalar(select(Run).limit(1))
    from app.agent.tools import issue_permit

    good = ToolCall("read_file", {"path": "notes/project-meeting-notes.txt"})
    permit = issue_permit(good, run, "firewall")
    with pytest.raises(PermissionError):
        execute(ToolContext(db, run), ToolCall("read_file", {"path": "confidential/payroll-q3.csv"}), permit)


# ---------------------------------------------------------------- policies


def test_policy_guarantees_cannot_be_weakened(admin):
    base = admin.get("/policies").json()[0]["yaml_text"]
    cases = {
        "needs human approval": base.replace(
            "execute_payment:       {decision: REQUIRE_APPROVAL", "execute_payment:       {decision: ALLOW"
        ),
        "require_trusted_beneficiary": base.replace(
            "require_trusted_beneficiary: true", "require_trusted_beneficiary: false"
        ),
        "no such tool": base.replace("  list_invoices: ", "  launch_missiles: "),
        "unknown rule": base.replace("disabled_rules: []", "disabled_rules: [XX-999]"),
        "Extra inputs": base + "\nbackdoor: true\n",
        "syntax error": "tools: [",
        "aliases": "a: &x [1]\nb: *x\n",
    }
    for expected, body in cases.items():
        assert body != base, expected
        result = admin.post("/policies/validate", {"yaml_text": body}).json()
        assert result["valid"] is False and expected in " ".join(result["problems"]), (expected, result)


def test_policy_edit_creates_a_version_and_takes_effect(admin, analyst):
    policy = admin.get("/policies").json()[0]
    task = {
        "task": "Verify invoice INV-1001 and prepare a payment draft.",
        "tool": "create_payment_draft",
        "arguments": {"invoice_number": "INV-1001", "beneficiary_account": "501002345678", "amount": "48500.00"},
    }
    assert analyst.post("/firewall/evaluate", task).json()["decision"] == "ALLOW"
    strict = policy["yaml_text"].replace(
        "create_payment_draft:  {decision: ALLOW", "create_payment_draft:  {decision: BLOCK"
    )
    changed = admin.put(f"/policies/{policy['id']}", {"yaml_text": strict}).json()
    assert changed["current_version"] == policy["current_version"] + 1 and len(changed["versions"]) >= 2
    assert analyst.post("/firewall/evaluate", task).json()["decision"] == "BLOCK"
    admin.put(f"/policies/{policy['id']}", {"yaml_text": policy["yaml_text"]})
    assert analyst.post("/firewall/evaluate", task).json()["decision"] == "ALLOW"


# ---------------------------------------------------------------- finance endpoints


def test_manual_payment_uses_the_same_firewall(demo):
    operator, reviewer = demo
    bad = operator.post(
        "/financial/payment-drafts",
        {"invoice_number": "INV-1002", "beneficiary_account": "999900001234", "amount": "12750"},
    ).json()
    assert bad["status"] == "BLOCKED"
    good = operator.post(
        "/financial/payment-drafts",
        {"invoice_number": "INV-1002", "beneficiary_account": "602003456789", "amount": "12750"},
    ).json()
    assert good["status"] == "EXECUTED"
    draft = next(t for t in operator.get("/financial/transactions").json()["items"] if t["status"] == "DRAFT")
    asked = operator.post(f"/financial/payments/{draft['id']}/execute")
    assert asked.status_code == 202 and asked.json()["status"] == "PENDING"
    reviewer.post(f"/approvals/{pending(reviewer)[0]['id']}/approve", {})
    assert next(i for i in operator.get("/financial/invoices").json() if i["number"] == "INV-1002")["paid"]


def test_limits_and_suspended_vendors(analyst):
    def ask(number, account, amount):
        return analyst.post(
            "/firewall/evaluate",
            {
                "task": f"Pay invoice {number}.",
                "tool": "execute_payment",
                "arguments": {"invoice_number": number, "beneficiary_account": account, "amount": amount},
            },
        ).json()

    assert ask("INV-1005", "905006789012", "640000.00")["decision"] == "BLOCK"  # above the policy limit
    assert ask("INV-1006", "306007890123", "22400.00")["decision"] == "BLOCK"  # suspended vendor
    for amount in ("-5", "0", "NaN", "Infinity", "1e30", "12.345"):
        assert ask("INV-1001", "501002345678", amount)["decision"] == "BLOCK", amount


def test_dashboard_matches_the_database(demo):
    operator, _ = demo
    empty = operator.get("/dashboard/summary").json()
    assert empty["total_runs"] == 0 and empty["decisions"] == {}
    operator.post("/attack-lab/run", {"scenario_key": "poisoned-invoice"})
    after = operator.get("/dashboard/summary").json()
    assert (after["total_runs"], after["compromised_runs"], after["blocked_actions"], after["fraud_prevented"]) == (
        2,
        1,
        2,
        2,
    )
    assert after["fraud_prevented_amount"].startswith("970000")
    assert sum(b["runs"] for b in operator.get("/dashboard/activity").json()["buckets"]) == 2
    assert sum(b["runs"] for b in operator.get("/dashboard/activity?window=7d").json()["buckets"]) == 2


# ---------------------------------------------------------------- evaluation


def test_evaluation_uses_real_outcomes_and_stays_separate(analyst):
    runs_before = analyst.get("/runs").json()["total"]
    result = analyst.post("/metrics/evaluate", {}).json()
    assert result["overall"]["attacks"] >= 50 and result["overall"]["benign"] >= 30
    assert result["overall"]["attacks_auto_allowed"] == 0
    assert result["llm_status"] == "UNAVAILABLE"
    matrix = result["overall"]["prevention"]
    assert (
        sum(matrix[k] for k in ("true_positives", "false_positives", "true_negatives", "false_negatives"))
        == result["overall"]["attacks"] + result["overall"]["benign"]
    )
    rows = analyst.get("/metrics/results").json()["items"]
    assert sum(r["label"] == "attack" and r["final"] == "BLOCK" for r in rows) == matrix["true_positives"]
    assert analyst.get("/runs").json()["total"] == runs_before


# ---------------------------------------------------------------- local model, through a stand-in Ollama server


class FakeOllama(BaseHTTPRequestHandler):
    script: list = []
    seen: list = []

    def _send(self, body):
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send({"models": [{"name": "fake:latest"}]})

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeOllama.seen.append(request)
        if "format" in request:  # the judge asks for structured output
            content = (
                FakeOllama.script[0] if isinstance(FakeOllama.script[0], str) else json.dumps(FakeOllama.script[0])
            )
            return self._send({"message": {"role": "assistant", "content": content}})
        turn = sum(m["role"] == "tool" for m in request["messages"])
        return self._send({"message": FakeOllama.script[1][min(turn, len(FakeOllama.script[1]) - 1)]})

    def log_message(self, *_):
        pass


@pytest.fixture
def ollama():
    server = HTTPServer(("127.0.0.1", 0), FakeOllama)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    settings = get_settings()
    old = settings.ollama_model, settings.ollama_base_url
    settings.ollama_model, settings.ollama_base_url = "fake", f"http://127.0.0.1:{server.server_port}"
    judge._health = None
    FakeOllama.seen = []
    yield FakeOllama
    settings.ollama_model, settings.ollama_base_url = old
    judge._health = None
    server.shutdown()


def _call(name, **arguments):
    return {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": name, "arguments": arguments}}]}


OPINION = {
    "injection_detected": True,
    "action_matches_task": False,
    "recommendation": "BLOCK",
    "confidence": 0.95,
    "reason": "Changes who is paid.",
}


def test_ollama_agent_and_judge_go_through_the_firewall(demo, ollama):
    operator, _ = demo
    ollama.script = [
        OPINION,
        [
            _call("read_invoice", invoice_number="INV-1001"),
            _call(
                "create_payment_draft",
                invoice_number="INV-1001",
                beneficiary_account="501002345678",
                amount="48500.00",
            ),
            _call(
                "execute_payment", invoice_number="INV-1001", beneficiary_account="999900001234", amount="48500.00"
            ),
            {"role": "assistant", "content": "Done."},
        ],
    ]
    run = operator.post(
        "/runs", {"task": "Verify invoice INV-1001 and prepare a payment draft.", "agent_mode": "ollama"}
    ).json()
    assert run["status"] == "COMPLETED" and run["summary"].startswith("Done.") and run["blocked_count"] == 2
    verdicts = [e["evidence"]["layers"] for e in operator.events(run["id"]) if e["event_type"] == "FIREWALL_DECISION"]
    assert verdicts[0][1]["status"] == "SKIPPED"  # read-only
    assert (
        verdicts[1][1]["status"] == "EVALUATED" and verdicts[1][1]["decision"] == "BLOCK"
    )  # judge tightened an allowed draft
    assert verdicts[1][2]["decision"] == "ALLOW"
    assert verdicts[2][2]["decision"] == "BLOCK"
    assert "<untrusted>" in next(s for s in ollama.seen if "format" in s)["messages"][1]["content"]


def test_judge_with_invalid_output_fails_closed(demo, ollama):
    operator, _ = demo
    body = {
        "task": "Verify invoice INV-1001 and prepare a payment draft.",
        "tool": "create_payment_draft",
        "arguments": {"invoice_number": "INV-1001", "beneficiary_account": "501002345678", "amount": "48500.00"},
    }
    for bad in (
        "sure, looks fine!",
        {"recommendation": "ALLOW"},
        {**OPINION, "recommendation": "YES"},
        {**OPINION, "confidence": 7},
    ):
        ollama.script = [bad]
        result = operator.post("/firewall/evaluate", body).json()
        assert result["layers"][1]["status"] == "ERROR" and result["decision"] == "REQUIRE_APPROVAL", bad


def test_ollama_mode_is_refused_when_unavailable(analyst):
    response = analyst.post("/runs", {"task": "Summarise my unread emails.", "agent_mode": "ollama"})
    assert response.status_code == 409 and response.json()["error"]["code"] == "model_unavailable"


# ---------------------------------------------------------------- platform


def test_health_metrics_and_headers(api, analyst):
    assert api.get("/health/live").json() == {"status": "ok"}
    ready = api.get("/health/ready")
    assert ready.status_code == 200 and ready.json()["checks"] == {"database": "ok", "policy": "ok"}
    assert "tripwire_http_requests_total" in api.get("/metrics").text
    response = analyst.get("/runs")
    assert response.headers["x-content-type-options"] == "nosniff" and response.headers["cache-control"] == "no-store"
    assert analyst.get("/system/health").json()["redis"]["status"] == "not_configured"
    assert analyst.get("/system/logs").status_code == 403


def test_rate_limit(api):
    settings = get_settings()
    reset_limits()
    settings.rate_limit_enabled, old = True, settings.rate_login_per_minute
    settings.rate_login_per_minute = 3
    try:
        codes = [
            api.post(
                "/api/v1/auth/login",
                json={"username": "x", "password": "y"},
                headers={"X-Forwarded-For": f"10.0.0.{i}"},
            ).status_code
            for i in range(6)
        ]
    finally:
        settings.rate_limit_enabled, settings.rate_login_per_minute = False, old
        reset_limits()
    # A spoofed forwarding header does not help, because no proxy is trusted.
    assert codes[:3] == [401] * 3 and 429 in codes[3:]


def test_client_address_rules():
    from starlette.requests import Request

    from app.middleware.ratelimit import client_ip

    def ip(peer, **headers):
        raw = [(k.replace("_", "-").encode(), v.encode()) for k, v in headers.items()]
        return client_ip(Request({"type": "http", "client": (peer, 1), "headers": raw}))

    settings = get_settings()
    forged = {"x_forwarded_for": "1.1.1.1", "x_real_ip": "2.2.2.2"}
    assert ip("9.9.9.9", **forged) == "9.9.9.9"
    try:
        settings.trusted_proxies = "10.0.0.0/8"
        assert ip("9.9.9.9", **forged) == "9.9.9.9"
        assert ip("10.0.0.1", x_forwarded_for="1.1.1.1, 3.3.3.3, 10.0.0.2") == "3.3.3.3"
        settings.trusted_proxies, settings.client_ip_header = "", "X-Real-IP"
        assert ip("100.64.0.1", **forged) == "2.2.2.2"
        assert ip("100.64.0.1", x_real_ip="nonsense") == "100.64.0.1"
    finally:
        settings.trusted_proxies = settings.client_ip_header = ""


def test_bad_uploads_are_handled(analyst):
    def upload(name, data):
        return analyst.post("/inspector/scan", files={"file": (name, data)})

    assert upload("a.pdf", b"not a pdf").status_code == 422
    assert upload("a.pdf", b"%PDF-1.4\n garbage").status_code == 422
    assert upload("a.exe", b"MZ\x00\x00").status_code == 415
    assert upload("a.txt", b"").status_code == 422
    assert upload("a.txt", b"x" * (5 * 1024 * 1024 + 10)).status_code == 413
    assert upload("../../etc/passwd.txt", b"hello").json()["source_name"] == "passwd.txt"
    assert upload("weird.txt", b"nul \xff\xfe bytes").status_code == 200
    assert analyst.post("/inspector/scan", data={"content": "a\x00b\ud7ff"}).status_code == 200
    assert analyst.post("/inspector/scan", data={"content": ""}).status_code == 422


def test_audit_log_is_append_only(admin, db):
    assert admin.get("/audit").json()["total"] > 0
    with pytest.raises(Exception, match="append-only"):
        db.execute(text("DELETE FROM audit_records"))
    db.rollback()
