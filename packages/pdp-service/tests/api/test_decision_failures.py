"""Every failure mode of plan section 4.7 fails closed with its own reason (S-4-58 to 70, S-4-83 to 88)."""

import asyncio
from datetime import timedelta
from typing import Any

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from authz_core.model import AuthEventType, Subject

from .harness import FakeAudit, MutableSubjects, Pdp


class PostgresDown(MutableSubjects):
    async def get(self, subject_id: str) -> Subject | None:
        raise ConnectionError("postgres unreachable")


class SlowSubjects(MutableSubjects):
    async def get(self, subject_id: str) -> Subject | None:
        await asyncio.sleep(1)
        return await super().get(subject_id)


class KvDown:
    async def get(self, key: str) -> str | None:
        raise RedisConnectionError("redis unreachable")

    async def set(self, key: str, value: str, ttl_seconds: int) -> None:
        raise RedisConnectionError("redis unreachable")

    async def incr(self, key: str) -> int:
        raise RedisConnectionError("redis unreachable")

    async def incr_window(self, key: str, ttl_seconds: int) -> int:
        raise RedisConnectionError("redis unreachable")


ALICE_FIN_042 = ("alice", "document", "fin-042", "read")


async def test_postgres_down_denies_attributes_unavailable() -> None:
    pdp = Pdp(subjects=PostgresDown())
    await pdp.login("alice")
    decision = await pdp.ask(*ALICE_FIN_042)
    assert (decision["decision"], decision["reasons"], decision["policy"]["result"]) == (
        "DENY",
        ["ATTRIBUTES_UNAVAILABLE"],
        "NOT_EVALUATED",
    )
    assert pdp.audit.queued[0].reasons == ("ATTRIBUTES_UNAVAILABLE",)


async def test_cache_store_down_still_decides_from_postgres_and_caches_nothing() -> None:
    pdp = Pdp(kv=KvDown())
    await pdp.login("alice")
    first, second = await pdp.ask(*ALICE_FIN_042), await pdp.ask(*ALICE_FIN_042)
    assert first["decision"] == second["decision"] == "ALLOW"
    assert [r.cache_hit for r in pdp.audit.records] == [False, False]


async def test_no_active_release_denies() -> None:
    pdp = Pdp(no_release=True)
    await pdp.login("alice")
    assert (await pdp.ask(*ALICE_FIN_042))["reasons"] == ["NO_ACTIVE_RELEASE"]


async def test_an_evaluator_bug_is_a_500_that_says_deny(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*args: Any) -> Any:
        raise RuntimeError("secret detail that must not leak")

    monkeypatch.setattr("authz_pdp.application.decision_service.evaluate", broken)
    pdp = Pdp()
    await pdp.login("alice")
    response = await pdp.post(pdp.body(*ALICE_FIN_042))
    body = response.json()
    assert (response.status_code, body["code"], body["decision"]) == (500, "ENGINE_FAILURE", "DENY")
    assert "secret" not in response.text
    assert "error_id" in body


async def test_the_deadline_denies_and_still_audits() -> None:
    pdp = Pdp(subjects=SlowSubjects(), deadline_ms=50)
    await pdp.login("alice")
    decision = await pdp.ask(*ALICE_FIN_042)
    assert decision["reasons"] == ["DECISION_TIMEOUT"]
    assert pdp.audit.queued[0].reasons == ("DECISION_TIMEOUT",)


async def test_audit_down_for_high_denies_and_queues_the_denial() -> None:
    pdp = Pdp(audit=FakeAudit(fail_sync=True))
    await pdp.login("bob")
    decision = await pdp.ask("bob", "document", "fin-900", "read", acr="mfa", auth_age=60)
    assert decision["reasons"] == ["AUDIT_UNAVAILABLE"]
    denial = pdp.audit.queued[0]
    assert (denial.decision, denial.reasons) == ("DENY", ("AUDIT_UNAVAILABLE",))
    # The explanation keeps what the pipeline had decided before the store failed.
    assert denial.detail["replaced"] == {
        "decision": "ALLOW",
        "reasons": ["POLICY_PERMIT", "POLICY_REQUIRES_STEP_UP", "STEP_UP_SATISFIED"],
    }


async def test_s_6_08_a_full_queue_writes_synchronously_and_keeps_the_decision() -> None:
    pdp = Pdp(audit=FakeAudit(capacity=0))
    await pdp.login("alice")
    assert (await pdp.ask(*ALICE_FIN_042))["decision"] == "ALLOW"
    assert [r.resource_id for r in pdp.audit.sync] == ["fin-042"]


async def test_s_6_07_a_full_queue_with_the_store_down_denies() -> None:
    pdp = Pdp(audit=FakeAudit(capacity=0, fail_sync=True))
    await pdp.login("alice")
    decision = await pdp.ask(*ALICE_FIN_042)
    assert (decision["decision"], decision["reasons"]) == ("DENY", ["AUDIT_UNAVAILABLE"])
    assert [(r.decision, r.reasons) for r in pdp.audit.queued] == [("DENY", ("AUDIT_UNAVAILABLE",))]


async def test_high_sensitivity_is_audited_before_the_response() -> None:
    pdp = Pdp()
    await pdp.login("bob")
    await pdp.ask("bob", "document", "fin-900", "read", acr="mfa", auth_age=60)
    await pdp.ask(*("bob", "document", "fin-042", "read"))
    assert [r.resource_id for r in pdp.audit.sync] == ["fin-900"]
    assert [r.resource_id for r in pdp.audit.queued] == ["fin-042"]


async def test_unknown_session_is_denied() -> None:
    pdp = Pdp()
    decision = await pdp.ask(*ALICE_FIN_042)
    assert (decision["decision"], decision["reasons"]) == ("DENY", ["SESSION_UNKNOWN"])


async def test_another_subjects_session_is_unknown_to_this_subject() -> None:
    pdp = Pdp()
    await pdp.login("bob", session="s-shared")
    decision = await pdp.ask(*ALICE_FIN_042, session="s-shared")
    assert decision["reasons"] == ["SESSION_UNKNOWN"]


async def test_ended_session_is_denied_and_terminated() -> None:
    pdp = Pdp()
    await pdp.login("alice")
    await pdp.event(AuthEventType.LOGOUT, "alice", at=pdp.clock.now - timedelta(minutes=1))
    decision = await pdp.ask(*ALICE_FIN_042)
    assert (decision["reasons"], decision["obligations"]) == (
        ["SESSION_ENDED"],
        [{"type": "TERMINATE_SESSION"}],
    )


async def test_unknown_resource_is_treated_as_high() -> None:
    pdp = Pdp()
    await pdp.login("alice")
    decision = await pdp.ask("alice", "document", "doc-missing", "read")
    assert (decision["decision"], decision["reasons"]) == (
        "DENY",
        ["POLICY_ERROR"],
    )  # G6 cannot rule out HR data
    assert [r.resource_id for r in pdp.audit.sync] == ["doc-missing"]


async def test_rate_limit_is_429_with_retry_after() -> None:
    pdp = Pdp(rate_limit=2)
    await pdp.login("alice")
    statuses = [(await pdp.post(pdp.body(*ALICE_FIN_042))).status_code for _ in range(3)]
    assert statuses == [200, 200, 429]
    refused = await pdp.post(pdp.body(*ALICE_FIN_042))
    assert (refused.json()["code"], refused.json()["decision"]) == ("RATE_LIMITED", "DENY")
    assert 0 < int(refused.headers["Retry-After"]) <= 60


async def test_idempotent_retry_replays_without_recording_twice() -> None:
    pdp = Pdp()
    await pdp.login("alice")
    body = pdp.body(*ALICE_FIN_042)
    first = (await pdp.post(body, {"Idempotency-Key": "retry-0001"})).json()
    again = (await pdp.post(body, {"Idempotency-Key": "retry-0001"})).json()
    assert first == again
    assert len(pdp.audit.records) == 1
    session = await pdp.store.session_facts("s-alice")
    assert session is not None
    assert len(session.sensitive) == 1  # fin-042 is MEDIUM: one SENSITIVE_ACTION, not two
    other = await pdp.post(
        pdp.body("alice", "document", "doc-handbook", "read"), {"Idempotency-Key": "retry-0001"}
    )
    assert (other.status_code, other.json()["code"]) == (422, "IDEMPOTENCY_CONFLICT")


async def test_forged_attributes_are_still_rejected() -> None:
    pdp = Pdp()
    body = pdp.body(*ALICE_FIN_042)
    body["subject"]["clearance"] = "HIGH"
    response = await pdp.post(body)
    assert (response.status_code, response.json()["code"]) == (400, "UNKNOWN_ATTRIBUTE")
