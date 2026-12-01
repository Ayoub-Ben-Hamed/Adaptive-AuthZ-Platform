"""Caches, epoch, rate limiter and PEP keys on the in-memory Kv (no Docker)."""

import json
import uuid
from datetime import UTC, datetime, time
from typing import Any

import pytest
from pydantic import SecretStr

from authz_core.model import (
    AUTHORIZE_EXAMPLE,
    AuthorizationRequest,
    Decision,
    EmploymentStatus,
    EmploymentType,
    PolicyResult,
    PolicySummary,
    ReasonCode,
    RiskLevel,
    Sensitivity,
    Subject,
    WorkingHours,
)
from authz_core.model.enums import Effect
from authz_pdp.adapters.kv import MemoryKv
from authz_pdp.application.caches import Caches, RateLimiter, request_hash
from authz_pdp.security.pep import authenticate_pep, parse_pep_keys


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def request(**context: Any) -> AuthorizationRequest:
    body = json.loads(json.dumps(AUTHORIZE_EXAMPLE))
    body["context"] |= context
    return AuthorizationRequest.model_validate_json(json.dumps(body))


ALICE = Subject(
    id="alice",
    display_name="Alice",
    department="finance",
    employment_type=EmploymentType.EMPLOYEE,
    employment_status=EmploymentStatus.ACTIVE,
    clearance=Sensitivity.MEDIUM,
    mfa_enrolled=True,
    manager_id="bob",
    groups=frozenset({"employees", "finance-analysts"}),
    working_hours=WorkingHours(tz="Europe/Paris", start=time(7), end=time(20)),
)
DECISION = Decision(
    decision_id=uuid.UUID(int=1),
    decision=Effect.ALLOW,
    reasons=(ReasonCode.POLICY_PERMIT,),
    policy=PolicySummary(result=PolicyResult.PERMIT, matched=("p2@1",), release=1),
    ttl_seconds=0,
)


async def test_memory_kv_expires_and_counts() -> None:
    clock = Clock()
    kv = MemoryKv(clock)
    await kv.set("a", "1", 30)
    assert await kv.get("a") == "1"
    clock.now += 30
    assert await kv.get("a") is None
    assert [await kv.incr_window("w", 60) for _ in range(3)] == [1, 2, 3]
    clock.now += 60
    assert await kv.incr_window("w", 60) == 1  # the window expired: a new one starts


async def test_attributes_round_trip_strictly_and_the_epoch_invalidates_them() -> None:
    caches = Caches(MemoryKv())
    epoch = await caches.epoch()
    assert epoch == 0
    await caches.put_subject(epoch, ALICE)
    assert await caches.subject(epoch, "alice") == ALICE  # frozenset, enums and time survive JSON
    new_epoch = await caches.bump_epoch()
    assert new_epoch == 1
    assert await caches.subject(new_epoch, "alice") is None


def test_the_decision_key_has_every_part() -> None:
    key = Caches.decision_key(7, 3, RiskLevel.MEDIUM, request())
    assert key == f"decision:7:3:MEDIUM:{request_hash(request())}"


@pytest.mark.parametrize(
    "change",
    [
        {"acr": "mfa"},
        {"auth_time": "2026-11-23T08:56:00Z"},
        {"ip": "198.51.100.11"},
        {"session_id": "s-other"},
    ],
)
def test_any_request_difference_is_another_key(change: dict[str, Any]) -> None:
    assert request_hash(request(**change)) != request_hash(request())


async def test_decision_cache_and_ttl() -> None:
    clock = Clock()
    caches = Caches(MemoryKv(clock))
    key = Caches.decision_key(1, 0, RiskLevel.LOW, request())
    await caches.put_decision(key, DECISION)
    assert await caches.decision(key) == DECISION
    clock.now += 30
    assert await caches.decision(key) is None


async def test_idempotency_store() -> None:
    caches = Caches(MemoryKv())
    await caches.put_idempotent("demo-app", "k-1", request(), DECISION)
    stored = await caches.idempotent("demo-app", "k-1")
    assert stored == (request_hash(request()), DECISION)
    assert await caches.idempotent("other-pep", "k-1") is None  # keys are per PEP


async def test_rate_limiter_fixed_window() -> None:
    limiter = RateLimiter(MemoryKv(), per_minute=3)
    t = datetime(2026, 12, 1, 9, 0, 45, tzinfo=UTC)
    results = [await limiter.hit("demo-app", t) for _ in range(4)]
    assert [r.allowed for r in results] == [True, True, True, False]
    assert results[-1].retry_after == 15
    assert (await limiter.hit("other-pep", t)).allowed  # per PEP
    assert (await limiter.hit("demo-app", datetime(2026, 12, 1, 9, 1, 0, tzinfo=UTC))).allowed  # next minute


KEYS = SecretStr("demo-app:demo-app-key-0123456789,batch:batch-key-0123456789")


def test_pep_keys_identify_the_pep() -> None:
    keys = parse_pep_keys(KEYS)
    assert authenticate_pep(keys, "demo-app-key-0123456789") == "demo-app"
    assert authenticate_pep(keys, "batch-key-0123456789") == "batch"
    assert authenticate_pep(keys, "demo-app-key-012345678") is None
    assert authenticate_pep(keys, None) is None
    assert authenticate_pep([], "anything") is None


@pytest.mark.parametrize(
    "raw",
    [
        "demo-app-key-0123456789",
        "demo-app:short",
        "Demo:demo-app-key-0123456789",
        "a:0123456789abcdef,a:0123456789abcdeg",
    ],
    ids=["no-id", "short-key", "bad-id", "duplicate"],
)
def test_malformed_pep_keys_are_rejected_without_echoing_them(raw: str) -> None:
    with pytest.raises(ValueError, match="AUTHZ_PEP_API_KEYS") as info:
        parse_pep_keys(SecretStr(raw))
    assert "0123456789" not in str(info.value)
