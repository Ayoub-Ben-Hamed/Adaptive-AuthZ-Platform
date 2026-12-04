"""What a decision leaves in the audit (plan A1, A6, A8): fields per outcome, cache hits, minimization,
correlation ids, and the deadline racing a waited write."""

import asyncio
import json
import uuid
from collections.abc import Sequence
from datetime import datetime

from authz_pdp.adapters.postgres.audit import AuditWriter, Row, WriterInfo
from authz_pdp.audit.build import correlation_id, truncate_ip

from .harness import NOW, PEP_KEY, Pdp

ALICE_FIN_042 = ("alice", "document", "fin-042", "read")


def test_s_6_12_ip_is_truncated_to_its_network() -> None:
    assert truncate_ip("198.51.100.10") == "198.51.100.0/24"
    assert truncate_ip("2001:db8:1234:5678::1") == "2001:db8:1234::/48"


def test_s_6_13_correlation_id_is_kept_generated_or_replaced() -> None:
    assert correlation_id("req-42.a_b") == "req-42.a_b"
    for bad in (None, "", "x" * 65, "evil\nline", "<script>"):
        generated = correlation_id(bad)
        assert uuid.UUID(generated).version == 7


async def test_s_6_01_allow_record_holds_what_explains_it() -> None:
    pdp = Pdp()
    await pdp.login("alice")
    response = await pdp.post(pdp.body(*ALICE_FIN_042), {"X-Request-Id": "req-7"})
    assert response.headers["X-Request-Id"] == "req-7"
    (rec,) = pdp.audit.records
    assert (rec.decision, rec.policy_result, rec.sensitivity, rec.correlation_id) == (
        "ALLOW",
        "PERMIT",
        "MEDIUM",
        "req-7",
    )
    assert uuid.UUID(response.json()["decision_id"]).version == 7
    assert rec.matched_policies
    assert set(rec.matched_policies) <= set(rec.applicable_policies)
    assert rec.risk_level == "LOW"
    assert rec.risk_score == 0
    detail = rec.detail
    json.dumps(detail)  # plain JSON: the JSONB column has no serializer for datetimes or decimals
    # Attributes used are exactly the leaf values of the candidate policies, not the whole bag.
    leaves = {k for p in detail["policies"] for leaf in p["leaves"] for k in leaf["values"]}
    assert set(detail["attributes_used"]) == leaves
    assert "subject.groups" not in detail["attributes_used"] or "subject.groups" in leaves
    assert [r["rule"] for r in detail["risk"]["rules"]] == ["R1", "R2", "R3", "R4", "R5", "R6"]
    assert detail["matrix"]["policy_result"] == "PERMIT"
    assert detail["request"]["context"]["ip_network"] == "198.51.100.0/24"


async def test_step_up_and_deny_records() -> None:
    pdp = Pdp()
    await pdp.login("bob")
    await pdp.ask("bob", "document", "fin-900", "read")
    await pdp.login("alice")
    await pdp.ask("alice", "document", "fin-900", "read")
    step_up, deny = pdp.audit.records
    assert (step_up.decision, step_up.detail["obligations"][0]["type"]) == ("STEP_UP", "STEP_UP")
    assert deny.decision == "DENY"
    assert deny.matched_policies == ()


async def test_s_6_02_cache_hit_points_to_its_origin() -> None:
    pdp = Pdp()
    await pdp.login("alice")
    first = await pdp.ask(*ALICE_FIN_042)
    await pdp.ask(*ALICE_FIN_042)
    origin, hit = pdp.audit.records
    assert (hit.cache_hit, hit.origin_decision_id) == (True, uuid.UUID(first["decision_id"]))
    assert hit.detail["policies"] == []
    assert hit.applicable_policies == ()
    assert hit.matched_policies == origin.matched_policies  # from the cached decision


async def test_s_6_11_no_secret_or_full_ip_is_stored() -> None:
    pdp = Pdp()
    await pdp.login("alice")
    await pdp.post(pdp.body(*ALICE_FIN_042), {"Idempotency-Key": "secret-idem-key-1"})
    stored = json.dumps([r.fact() | {"detail": r.detail} for r in pdp.audit.records], default=str)
    for secret in (PEP_KEY, "secret-idem-key-1", "198.51.100.10"):
        assert secret not in stored


class BlockedSink:
    """A store that accepts the write only when released."""

    def __init__(self) -> None:
        self.release = asyncio.Event()
        self.rows: list[Row] = []

    async def write(self, rows: Sequence[Row], writer: WriterInfo | None) -> None:
        await self.release.wait()
        self.rows.extend(rows)

    async def close(self, writer_id: uuid.UUID, stopped_at: datetime, last_seq: int) -> None:
        return None


async def test_deadline_before_the_waited_write_starts_swaps_the_record() -> None:
    sink = BlockedSink()
    writer = AuditWriter(sink, clock=lambda: NOW)  # no task: the record stays queued
    pdp = Pdp(audit=writer, deadline_ms=50)
    await pdp.login("bob")
    decision = await pdp.ask("bob", "document", "fin-900", "read", acr="mfa", auth_age=60)
    assert decision["reasons"] == ["DECISION_TIMEOUT"]
    task = asyncio.create_task(writer.run())
    sink.release.set()
    await writer.stop(task)
    (row,) = sink.rows
    assert (row.fact["decision"], row.fact["reasons"]) == ("DENY", ["DECISION_TIMEOUT"])
    assert row.detail["replaced"]["decision"] == "ALLOW"


async def test_deadline_during_the_write_waits_for_its_outcome() -> None:
    sink = BlockedSink()
    writer = AuditWriter(sink, clock=lambda: NOW)
    task = asyncio.create_task(writer.run())
    pdp = Pdp(audit=writer, deadline_ms=50)
    await pdp.login("bob")
    asyncio.get_running_loop().call_later(0.2, sink.release.set)
    decision = await pdp.ask("bob", "document", "fin-900", "read", acr="mfa", auth_age=60)
    await writer.stop(task)
    (row,) = sink.rows
    # The record was already being written: the answer is the one stored, late but consistent.
    assert decision["decision"] == row.fact["decision"] == "ALLOW"


def test_ips_inside_reasons_are_scrubbed() -> None:
    from authz_pdp.audit.build import scrub_ips  # noqa: PLC0415

    text = "login from 203.0.113.30 then 2001:db8:1:2::5, ratio 1.5, at 10:42:00"
    assert scrub_ips(text) == "login from 203.0.113.0/24 then 2001:db8:1::/48, ratio 1.5, at 10:42:00"
    assert scrub_ips({"ip": "198.51.100.10", "km": "12"}) == {"ip": "198.51.100.0/24", "km": "12"}
