"""The audit API's gate and parameter checks (no database needed: both run before any read), and the
explanation built from records the real pipeline produced (S-6-19, S-6-18 cursor, 4.6)."""

import base64
import uuid
from typing import Any

import httpx
import pytest

from authz_pdp.audit.explain import explain
from authz_pdp.audit.record import AuditRecord
from authz_pdp.main import create_app
from authz_pdp.settings import Env, Settings

from .harness import Pdp


def app_settings() -> Settings:
    return Settings(
        env=Env.TEST,
        database_url="postgresql+asyncpg://unused/unused",  # type: ignore[arg-type]
        redis_url="redis://unused",  # type: ignore[arg-type]
        admin_user="admin",
        admin_password="admin-password",  # type: ignore[arg-type]
        auditor_user="auditor",
        auditor_password="auditor-password",  # type: ignore[arg-type]
    )


def basic(user: str, password: str) -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


AUDITOR = basic("auditor", "auditor-password")


async def get(path: str, headers: dict[str, str] | None = None) -> httpx.Response:
    transport = httpx.ASGITransport(app=create_app(app_settings()), raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://pdp") as client:
        return await client.get(path, headers=headers or {})


@pytest.mark.parametrize(
    "headers",
    [None, basic("auditor", "wrong"), basic("admin", "auditor-password"), {"Authorization": "Bearer x"}],
)
async def test_s_6_19_reads_need_auditor_or_admin_credentials(headers: dict[str, str] | None) -> None:
    response = await get("/api/v1/audit/decisions", headers)
    assert (response.status_code, response.json()["code"]) == (401, "UNAUTHENTICATED")
    assert "decision" not in response.json()  # not the decision API
    assert response.headers["WWW-Authenticate"].startswith('Basic realm="authz-audit"')


async def test_s_6_19_the_auditor_cannot_use_the_admin_api() -> None:
    response = await get("/api/v1/admin/policies", AUDITOR)
    assert response.status_code == 401


@pytest.mark.parametrize(
    ("query", "code"),
    [
        ("?colour=red", "UNKNOWN_ATTRIBUTE"),
        ("?limit=0", "INVALID_REQUEST"),
        ("?limit=500", "INVALID_REQUEST"),
        ("?from=2026-11-01T00:00:00", "INVALID_REQUEST"),  # no zone
        ("?subject_id=Robert');DROP", "INVALID_REQUEST"),
        ("?decision=MAYBE", "INVALID_REQUEST"),
        ("?limit=5&limit=6", "INVALID_REQUEST"),
        ("?cursor=bm90LWEtY3Vyc29y", "INVALID_REQUEST"),
        ("?from=2026-01-01T00:00:00Z&to=2026-12-01T00:00:00Z", "INVALID_REQUEST"),  # over 93 days
        ("?from=2026-12-02T00:00:00Z&to=2026-12-01T00:00:00Z", "INVALID_REQUEST"),
    ],
)
async def test_invalid_parameters_are_refused_before_any_read(query: str, code: str) -> None:
    for admin_or_auditor in (AUDITOR, basic("admin", "admin-password")):
        response = await get(f"/api/v1/audit/decisions{query}", admin_or_auditor)
        assert (response.status_code, response.json()["code"]) == (400, code), response.text


async def test_unknown_aggregation_is_404() -> None:
    response = await get("/api/v1/audit/stats/everything", AUDITOR)
    assert (response.status_code, response.json()["code"]) == (404, "NOT_FOUND")


def stored(record: AuditRecord, seq: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """The record as the store returns it (``_public`` form)."""
    fact = record.fact() | {"writer_id": str(uuid.uuid7()), "seq": seq}
    fact = {k: str(v) if isinstance(v, uuid.UUID) else v for k, v in fact.items()}
    return fact | {"latency_ms": float(record.latency_ms)}, record.detail


async def test_explanation_of_a_step_up_reads_like_the_pipeline() -> None:
    pdp = Pdp()
    await pdp.login("bob")
    await pdp.ask("bob", "expense", "exp-1002", "approve")
    (rec,) = pdp.audit.records
    text = explain(*stored(rec, 1))
    assert text["summary"].startswith("STEP_UP for bob to approve expense exp-1002: a policy permits it")
    titles = [s["title"] for s in text["steps"]]
    assert titles == [
        "Request",
        "Attributes the policies read",
        "Policies",
        "Combining",
        "Risk",
        "Decision matrix",
        "Operations",
    ]
    body = "\n".join(line for s in text["steps"] for line in s["lines"])
    for fragment in (
        "p6-expense-approve-director@1 (STANDARD): PERMIT",
        "resource.amount gt 5000.00: TRUE (resource.amount = 7200.00)",
        "Obligation: STEP_UP acr mfa within 900 s.",
        "From 198.51.100.0/24 (CORPORATE, FR)",
        "Result: STEP_UP, because a policy permits it; the policy requires a recent MFA.",
    ):
        assert fragment in body, fragment
    assert "198.51.100.10" not in body


async def test_explanation_of_a_cache_hit_uses_its_origin() -> None:
    pdp = Pdp()
    await pdp.login("alice")
    await pdp.ask("alice", "document", "fin-042", "read")
    await pdp.ask("alice", "document", "fin-042", "read")
    origin, hit = pdp.audit.records
    text = explain(*stored(hit, 2), origin=stored(origin, 1))
    attributes = text["steps"][1]["lines"]
    assert attributes[0].startswith("Served from the decision cache")
    assert any(line.startswith("subject.") for line in attributes[1:])
    alone = explain(*stored(hit, 2))
    assert "no longer in the audit" in alone["steps"][1]["lines"][0]


def test_explanation_survives_a_detail_of_another_shape() -> None:
    """Records live 13 months: an older or partial detail must still explain, not raise (found in the
    browser on synthetic records whose policy trace had no tier)."""
    fact = {
        "decision_id": str(uuid.uuid7()),
        "decision": "DENY",
        "reasons": ["POLICY_DENY"],
        "policy_result": "DENY",
        "subject_id": "alice",
        "action": "read",
        "resource_type": "document",
        "resource_id": "fin-042",
        "pep_id": "demo-app",
        "session_id": "s-1",
        "latency_ms": 1.0,
        "correlation_id": "r",
        "writer_id": str(uuid.uuid7()),
        "seq": 1,
    }
    details: tuple[dict[str, Any], ...] = (
        {},
        {
            "policies": [{"policy": "p1"}],
            "risk": {"rules": [{"rule": "R1"}]},
            "combining": {"result": "DENY"},
        },
        {"replaced": {}},
    )
    for detail in details:
        text = explain(fact, detail)
        assert len(text["steps"]) == 7
