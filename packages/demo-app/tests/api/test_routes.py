"""Protected routes in both PEP modes: what the PDP is asked, and what each answer does."""

import csv
import io
import json
from pathlib import Path

from demo_harness import Demo, decision

from authz_demo.content import load_content

PDP_SEED = Path(__file__).resolve().parents[3] / "pdp-service" / "seed"


def test_content_matches_the_pdp_seed() -> None:
    """The PDP decides on its copy of the attributes and this app acts on its own: they must agree."""
    resources = json.loads((PDP_SEED / "resources.json").read_text(encoding="utf-8"))
    content = load_content()
    mine = {
        **dict.fromkeys(content.documents, "document"),
        **dict.fromkeys(content.expenses, "expense"),
        **dict.fromkeys(content.payroll_exports, "payroll_export"),
        **dict.fromkeys(content.ops_consoles, "ops_console"),
    }
    assert mine == {r["id"]: r["type"] for r in resources}
    for r in resources:
        if r["type"] == "expense":
            assert str(content.expenses[r["id"]].amount) == r["amount"]
            assert content.expenses[r["id"]].owner_id == r["owner_id"]


async def test_the_pdp_gets_ids_and_observed_context_only(demo: Demo) -> None:
    await demo.login("alice")
    response = await demo.http.get("/documents/fin-042")
    assert response.status_code == 200
    assert "Q3 budget review" in response.text
    (request,) = demo.platform.authorize
    assert request["subject"] == {"id": "alice"}
    assert request["resource"] == {"type": "document", "id": "fin-042"}
    assert request["action"] == "read"
    context = request["context"]
    assert context["session_id"] == demo.platform.events[0]["session_id"]
    assert context["ip"] == "198.51.100.10"
    assert context["acr"] == "pwd"
    assert context["channel"] == "web"
    assert context["break_glass"] is False
    assert "device_id" not in context  # no signed device cookie in this browser


async def test_deny_shows_a_decision_id_and_no_content(demo: Demo) -> None:
    await demo.login("alice")
    demo.platform.answers["fin-900"] = decision("DENY", reasons=("NO_APPLICABLE_POLICY",))
    response = await demo.http.get("/documents/fin-900")
    assert response.status_code == 403
    assert "Acquisition plan" not in response.text
    assert "NO_APPLICABLE_POLICY" not in response.text  # reasons stay in logs
    api = await demo.http.get("/documents/fin-900", headers={"Accept": "application/json"})
    assert api.status_code == 403
    assert api.json()["code"] == "ACCESS_DENIED"


async def test_step_up_unavailable_gets_a_help_desk_hint(demo: Demo) -> None:
    await demo.login("grace")
    demo.platform.answers["fin-900"] = decision("DENY", reasons=("POLICY_PERMIT", "STEP_UP_UNAVAILABLE"))
    response = await demo.http.get("/documents/fin-900")
    assert response.status_code == 403
    assert "enroll MFA" in response.text


async def test_the_pdp_unavailable_is_503_with_retry_after(demo: Demo) -> None:
    await demo.login("alice")
    demo.platform.default = __import__("httpx").Response(500, json={"code": "ENGINE_FAILURE"})
    response = await demo.http.get("/documents/fin-042")
    assert response.status_code == 503
    assert response.headers["retry-after"] == "5"
    assert "Q3 budget review" not in response.text


async def test_edit_needs_the_csrf_token(demo: Demo) -> None:
    await demo.login("bob")
    refused = await demo.http.post("/documents/fin-042/edit", data={"body": "forged"})
    assert refused.status_code == 403
    saved = await demo.http.post("/documents/fin-042/edit", data={"body": "new text", "csrf": demo.csrf()})
    assert saved.status_code == 303
    assert "new text" in (await demo.http.get("/documents/fin-042")).text
    assert "forged" not in (await demo.http.get("/documents/fin-042")).text


async def test_a_cross_origin_post_never_reaches_the_pdp(demo: Demo) -> None:
    await demo.login("bob")
    before = len(demo.platform.authorize)
    response = await demo.http.post(
        "/expenses/exp-1001/pay", data={"csrf": demo.csrf()}, headers={"Origin": "http://evil.test"}
    )
    assert response.status_code == 403
    assert len(demo.platform.authorize) == before
    assert demo.app.state.demo.content.expenses["exp-1001"].status == "SUBMITTED"


async def test_payout_happens_once_and_reports_the_completed_action(demo: Demo) -> None:
    await demo.login("bob")
    confirm = await demo.http.get("/expenses/exp-1001/pay")
    assert "Pay 300.00 EUR to alice?" in confirm.text
    first = await demo.http.post("/expenses/exp-1001/pay", data={"csrf": demo.csrf()})
    assert first.status_code == 303
    second = await demo.http.post("/expenses/exp-1001/pay", data={"csrf": demo.csrf()})
    assert second.status_code == 409
    expense = demo.app.state.demo.content.expenses["exp-1001"]
    assert (expense.status, expense.paid_by) == ("PAID", "bob")
    sensitive = [e for e in demo.platform.events if e["type"] == "SENSITIVE_ACTION"]
    assert len(sensitive) == 1  # the refused second payout reports nothing
    assert [r["action"] for r in demo.platform.authorize] == ["approve", "approve", "approve"]


async def test_payroll_export_is_a_csv_that_is_never_cached(demo: Demo) -> None:
    await demo.login("carol")
    response = await demo.http.get("/hr/payroll/payroll-2026-11")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    rows = list(csv.reader(io.StringIO(response.text)))
    assert rows[0] == ["employee", "net_pay_eur"]
    assert demo.platform.authorize[-1]["action"] == "export"
    (sensitive,) = [e for e in demo.platform.events if e["type"] == "SENSITIVE_ACTION"]
    assert sensitive["user_id"] == "carol"


async def test_break_glass_declaration_reaches_the_pdp_as_context(demo: Demo) -> None:
    await demo.login("erin")
    bad = await demo.http.post("/ops/break-glass", data={"ticket": "<script>", "csrf": demo.csrf()})
    assert bad.status_code == 400
    declared = await demo.http.post("/ops/break-glass", data={"ticket": "INC-4711", "csrf": demo.csrf()})
    assert declared.headers["location"] == "/ops/console/restart"
    await demo.http.get("/ops/console/restart")
    context = demo.platform.authorize[-1]["context"]
    assert (context["break_glass"], context["ticket_id"]) == (True, "INC-4711")
    demo.clock.advance(minutes=6)
    await demo.http.get("/ops/console/restart")
    assert demo.platform.authorize[-1]["context"]["break_glass"] is False  # expired after 5 minutes


async def test_an_invalid_resource_id_is_refused_without_asking_the_pdp(demo: Demo) -> None:
    await demo.login("alice")
    assert (await demo.http.get("/documents/FIN-900")).status_code == 404
    assert demo.platform.authorize == []
