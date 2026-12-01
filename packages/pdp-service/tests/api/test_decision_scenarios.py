"""D-01 to D-44 of decision-model.md section 8, end to end through POST /api/v1/authorize (S-4-01 to S-4-44).

Each case builds its risk state from events, the way producers would, then asks the PDP.
"""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from authz_core.model import AuthEventType
from authz_core.risk.memory_store import InMemoryRiskStateStore

from .harness import HOME, HOSTING, NOW, SAO_PAULO, TOR, FakeAudit, Pdp

T = AuthEventType
Setup = Callable[[Pdp], Awaitable[None]]


async def plain(pdp: Pdp, user: str, **login: Any) -> None:
    await pdp.login(user, **login)


def logged_in(user: str, **login: Any) -> Setup:
    return lambda pdp: plain(pdp, user, **login)


def traveled(user: str, *, device: str = "dev-new") -> Setup:
    """Office login 90 min ago in another session, then a Sao Paulo login 5 min ago: R3 40 (+ R2 20)."""

    async def setup(pdp: Pdp) -> None:
        await pdp.login(user, session=f"s-{user}-old", at=pdp.clock.now - timedelta(minutes=90))
        await pdp.login(user, ip=SAO_PAULO, device=device, at=pdp.clock.now - timedelta(minutes=5))

    return setup


def traveled_then_step_up(user: str) -> Setup:
    async def setup(pdp: Pdp) -> None:
        await traveled(user)(pdp)
        await pdp.event(
            T.STEP_UP_SUCCESS, user, ip=SAO_PAULO, device="dev-new", at=pdp.clock.now - timedelta(seconds=60)
        )

    return setup


def failures_then_login(user: str, count: int, ip: str, device: str | None) -> Setup:
    async def setup(pdp: Pdp) -> None:
        for i in range(count):
            await pdp.event(T.LOGIN_FAILURE, user, ip=ip, at=pdp.clock.now - timedelta(minutes=3, seconds=i))
        await pdp.login(user, ip=ip, device=device, at=pdp.clock.now - timedelta(minutes=2))

    return setup


def sensitive_burst(user: str, count: int) -> Setup:
    async def setup(pdp: Pdp) -> None:
        await pdp.login(user)
        for i in range(count):
            await pdp.event(
                T.SENSITIVE_ACTION,
                user,
                device=f"dev-{user}-laptop",
                at=pdp.clock.now - timedelta(seconds=120 - i),
            )

    return setup


class RedisDown(InMemoryRiskStateStore):
    """A risk store that fails like an unreachable Redis."""

    async def session_facts(self, session_id: str) -> Any:
        raise RedisConnectionError("redis unreachable")


@dataclass
class Case:
    id: str
    setup: Setup
    ask: tuple[str, str, str, str]
    decision: str
    reasons: list[str]
    request: dict[str, Any] = field(default_factory=dict)
    obligations: list[dict[str, Any]] = field(default_factory=list)
    advice: list[str] = field(default_factory=list)
    now: datetime = NOW
    pdp: dict[str, Any] = field(default_factory=dict)


STEP_UP_900 = [{"type": "STEP_UP", "acr": "mfa", "max_age": 900}]
STEP_UP_300 = [{"type": "STEP_UP", "acr": "mfa", "max_age": 300}]
PERMIT = "POLICY_PERMIT"

CASES = [
    Case("D-01", logged_in("alice"), ("alice", "document", "doc-handbook", "read"), "ALLOW", [PERMIT]),
    Case("D-02", logged_in("alice"), ("alice", "document", "fin-042", "read"), "ALLOW", [PERMIT]),
    Case(
        "D-03",
        logged_in("alice", device="dev-new"),
        ("alice", "document", "fin-042", "read"),
        "ALLOW",
        [PERMIT],
        {"device": "dev-new"},
    ),
    Case(
        "D-04",
        logged_in("alice", device="dev-new"),
        ("alice", "document", "fin-042", "read"),
        "ALLOW",
        [PERMIT],
        {"device": "dev-new"},
        now=datetime.fromisoformat("2026-11-23T21:30:00+00:00"),
    ),
    Case(
        "D-05", logged_in("alice"), ("alice", "document", "fin-900", "read"), "DENY", ["NO_APPLICABLE_POLICY"]
    ),
    Case(
        "D-06",
        logged_in("bob"),
        ("bob", "document", "fin-900", "read"),
        "STEP_UP",
        [PERMIT, "POLICY_REQUIRES_STEP_UP"],
        obligations=STEP_UP_900,
    ),
    Case(
        "D-07",
        logged_in("bob"),
        ("bob", "document", "fin-900", "read"),
        "ALLOW",
        [PERMIT, "POLICY_REQUIRES_STEP_UP", "STEP_UP_SATISFIED"],
        {"acr": "mfa", "auth_age": 300},
    ),
    Case(
        "D-08",
        logged_in("bob"),
        ("bob", "document", "fin-900", "read"),
        "STEP_UP",
        [PERMIT, "POLICY_REQUIRES_STEP_UP"],
        {"acr": "mfa", "auth_age": 1200},
        obligations=STEP_UP_900,
    ),
    Case(
        "D-09",
        logged_in("bob", ip=TOR),
        ("bob", "document", "fin-900", "read"),
        "ALLOW",
        [PERMIT, "RISK_REQUIRES_STEP_UP", "POLICY_REQUIRES_STEP_UP", "STEP_UP_SATISFIED"],
        {"ip": TOR, "acr": "mfa", "auth_age": 200},
    ),
    Case(
        "D-10",
        logged_in("bob", ip=TOR),
        ("bob", "document", "fin-042", "read"),
        "ALLOW",
        [PERMIT],
        {"ip": TOR},
    ),
    Case(
        "D-11",
        traveled("bob"),
        ("bob", "document", "fin-900", "read"),
        "STEP_UP",
        [PERMIT, "STEP_UP_REDUCES_RISK", "POLICY_REQUIRES_STEP_UP"],
        {"ip": SAO_PAULO, "device": "dev-new"},
        obligations=STEP_UP_900,
    ),
    Case(
        "D-12",
        traveled_then_step_up("bob"),
        ("bob", "document", "fin-900", "read"),
        "ALLOW",
        [PERMIT, "POLICY_REQUIRES_STEP_UP", "STEP_UP_SATISFIED"],
        {"ip": SAO_PAULO, "device": "dev-new", "acr": "mfa", "auth_age": 60},
    ),
    Case(
        "D-13",
        traveled("alice"),
        ("alice", "document", "doc-handbook", "read"),
        "STEP_UP",
        [PERMIT, "RISK_REQUIRES_STEP_UP"],
        {"ip": SAO_PAULO, "device": "dev-new"},
        obligations=STEP_UP_900,
    ),
    Case(
        "D-14",
        failures_then_login("alice", 10, HOSTING, "dev-new"),
        ("alice", "document", "doc-handbook", "read"),
        "DENY",
        [PERMIT, "RISK_CRITICAL"],
        {"ip": HOSTING, "device": "dev-new"},
        obligations=[{"type": "TERMINATE_SESSION"}],
    ),
    Case("D-15", logged_in("dave"), ("dave", "document", "fin-900", "read"), "DENY", ["GUARDRAIL_DENY"]),
    Case("D-16", logged_in("dave"), ("dave", "document", "fin-042", "read"), "ALLOW", [PERMIT]),
    Case(
        "D-17", logged_in("frank"), ("frank", "document", "doc-handbook", "read"), "DENY", ["GUARDRAIL_DENY"]
    ),
    Case("D-18", logged_in("alice"), ("alice", "expense", "exp-1001", "update"), "ALLOW", [PERMIT]),
    Case("D-19", logged_in("alice"), ("alice", "expense", "exp-1001", "approve"), "DENY", ["GUARDRAIL_DENY"]),
    Case("D-20", logged_in("bob"), ("bob", "expense", "exp-1001", "approve"), "ALLOW", [PERMIT]),
    Case(
        "D-21",
        logged_in("bob"),
        ("bob", "expense", "exp-1002", "approve"),
        "STEP_UP",
        [PERMIT, "POLICY_REQUIRES_STEP_UP"],
        obligations=STEP_UP_900,
    ),
    Case(
        "D-22",
        logged_in("alice"),
        ("alice", "expense", "exp-1003", "approve"),
        "DENY",
        ["NO_APPLICABLE_POLICY"],
    ),
    Case("D-23", logged_in("bob"), ("bob", "expense", "exp-1003", "approve"), "DENY", ["GUARDRAIL_DENY"]),
    Case(
        "D-24",
        logged_in("carol"),
        ("carol", "payroll_export", "payroll-2026-11", "export"),
        "STEP_UP",
        [PERMIT, "POLICY_REQUIRES_STEP_UP"],
        obligations=STEP_UP_900,
    ),
    Case(
        "D-25",
        logged_in("carol"),
        ("carol", "payroll_export", "payroll-2026-11", "export"),
        "ALLOW",
        [PERMIT, "POLICY_REQUIRES_STEP_UP", "STEP_UP_SATISFIED"],
        {"acr": "mfa", "auth_age": 120},
    ),
    Case(
        "D-26",
        logged_in("carol"),
        ("carol", "payroll_export", "payroll-2026-11", "export"),
        "DENY",
        [PERMIT, "POLICY_REQUIRES_STEP_UP", "STEP_UP_UNAVAILABLE"],
        {"channel": "api"},
    ),
    Case(
        "D-27",
        traveled("grace"),
        ("grace", "document", "sales-210", "read"),
        "DENY",
        [PERMIT, "RISK_REQUIRES_STEP_UP", "STEP_UP_UNAVAILABLE"],
        {"ip": SAO_PAULO, "device": "dev-new"},
    ),
    Case(
        "D-28",
        logged_in("svc-reporting", ip="10.20.1.5", device=None),
        ("svc-reporting", "document", "fin-042", "read"),
        "ALLOW",
        [PERMIT],
        {"ip": "10.20.1.5", "device": None, "channel": "api"},
    ),
    Case(
        "D-29",
        logged_in("svc-reporting", ip="10.20.1.5", device=None),
        ("svc-reporting", "document", "fin-900", "read"),
        "DENY",
        ["NO_APPLICABLE_POLICY"],
        {"ip": "10.20.1.5", "device": None, "channel": "api"},
    ),
    Case(
        "D-30",
        logged_in("erin", ip=HOME),
        ("erin", "ops_console", "ops-console-prod", "admin"),
        "DENY",
        ["NO_APPLICABLE_POLICY"],
        {"ip": HOME},
    ),
    Case(
        "D-31",
        logged_in("erin", ip=HOME),
        ("erin", "ops_console", "ops-console-prod", "admin"),
        "STEP_UP",
        ["BREAK_GLASS_USED", "POLICY_REQUIRES_STEP_UP"],
        {"ip": HOME, "break_glass": True, "ticket": "INC-4711"},
        obligations=STEP_UP_300,
        advice=["AUDIT_ALERT"],
    ),
    Case(
        "D-32",
        logged_in("erin", ip=HOME),
        ("erin", "ops_console", "ops-console-prod", "admin"),
        "ALLOW",
        ["BREAK_GLASS_USED", "POLICY_REQUIRES_STEP_UP", "STEP_UP_SATISFIED"],
        {"ip": HOME, "break_glass": True, "ticket": "INC-4711", "acr": "mfa", "auth_age": 60},
        advice=["AUDIT_ALERT"],
    ),
    Case(
        "D-33",
        logged_in("erin", ip=HOME),
        ("erin", "ops_console", "ops-console-prod", "admin"),
        "DENY",
        ["NO_APPLICABLE_POLICY"],
        {"ip": HOME, "break_glass": True, "ticket": "urgent"},
    ),
    Case(
        "D-34",
        logged_in("alice"),
        ("alice", "document", "fin-900", "read"),
        "DENY",
        ["NO_APPLICABLE_POLICY"],
        {"break_glass": True, "ticket": "INC-1"},
    ),
    Case(
        "D-35",
        traveled("erin"),
        ("erin", "ops_console", "ops-console-prod", "admin"),
        "STEP_UP",
        ["BREAK_GLASS_USED", "STEP_UP_REDUCES_RISK", "POLICY_REQUIRES_STEP_UP"],
        {"ip": SAO_PAULO, "device": "dev-new", "break_glass": True, "ticket": "INC-4711"},
        obligations=STEP_UP_300,
        advice=["AUDIT_ALERT"],
    ),
    Case(
        "D-36",
        failures_then_login("erin", 10, TOR, "dev-new"),
        ("erin", "ops_console", "ops-console-prod", "admin"),
        "DENY",
        ["BREAK_GLASS_USED", "RISK_CRITICAL"],
        {
            "ip": TOR,
            "device": "dev-new",
            "break_glass": True,
            "ticket": "INC-4711",
            "acr": "mfa",
            "auth_age": 60,
        },
        obligations=[{"type": "TERMINATE_SESSION"}],
        advice=["AUDIT_ALERT"],
    ),
    Case("D-37", logged_in("bob"), ("bob", "document", "doc-legal-7", "delete"), "DENY", ["GUARDRAIL_DENY"]),
    Case("D-38", logged_in("bob"), ("bob", "document", "fin-042", "update"), "ALLOW", [PERMIT]),
    Case(
        "D-39",
        logged_in("alice"),
        ("alice", "document", "fin-042", "read"),
        "STEP_UP",
        [PERMIT, "RISK_UNAVAILABLE", "RISK_REQUIRES_STEP_UP"],
        obligations=STEP_UP_900,
        pdp={"store": "redis-down"},
    ),
    Case(
        "D-40",
        logged_in("bob"),
        ("bob", "document", "fin-900", "read"),
        "DENY",
        [PERMIT, "RISK_UNAVAILABLE", "RISK_TOO_HIGH_FOR_SENSITIVITY"],
        {"acr": "mfa", "auth_age": 60},
        pdp={"store": "redis-down"},
    ),
    Case(
        "D-41",
        logged_in("mallory", device=None),
        ("mallory", "document", "doc-handbook", "read"),
        "DENY",
        ["POLICY_ERROR"],
        {"device": None},
    ),
    Case(
        "D-42",
        sensitive_burst("bob", 35),
        ("bob", "document", "fin-042", "read"),
        "STEP_UP",
        [PERMIT, "RISK_REQUIRES_STEP_UP"],
        obligations=STEP_UP_900,
    ),
    Case(
        "D-43",
        sensitive_burst("bob", 35),
        ("bob", "document", "fin-900", "read"),
        "DENY",
        [PERMIT, "RISK_TOO_HIGH_FOR_SENSITIVITY"],
        {"acr": "mfa", "auth_age": 30},
    ),
    Case(
        "D-44",
        logged_in("carol"),
        ("carol", "payroll_export", "payroll-2026-11", "export"),
        "DENY",
        ["AUDIT_UNAVAILABLE"],
        {"acr": "mfa", "auth_age": 120},
        pdp={"audit": "down"},
    ),
]


def pdp_for(case: Case) -> Pdp:
    options: dict[str, Any] = {}
    if case.pdp.get("store") == "redis-down":
        options["store"] = RedisDown()
    if case.pdp.get("audit") == "down":
        options["audit"] = FakeAudit(fail_sync=True)
    return Pdp(case.now, **options)


@pytest.mark.parametrize("case", CASES, ids=[c.id for c in CASES])
async def test_decision_model_row(case: Case) -> None:
    pdp = pdp_for(case)
    if not isinstance(pdp.store, RedisDown):
        await case.setup(pdp)
    decision = await pdp.ask(*case.ask, **case.request)
    assert (decision["decision"], decision["reasons"]) == (case.decision, case.reasons)
    assert decision["obligations"] == case.obligations
    assert decision["advice"] == case.advice
    assert decision["ttl_seconds"] == 0


def test_every_decision_model_example_is_covered() -> None:
    """All 44 example rows of decision-model.md section 8 are cases above."""
    covered = {c.id for c in CASES}
    assert {f"D-{i:02d}" for i in range(1, 45)} - covered == set()
