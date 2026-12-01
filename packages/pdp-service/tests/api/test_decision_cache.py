"""The cache invalidation matrix, row by row: a cached decision, a change, and the next answer is never the
stale one (S-4-71 to S-4-82)."""

from datetime import timedelta

from authz_core.model import AuthEventType, EmploymentStatus

from .harness import SAO_PAULO, Pdp, seed_release

ALICE_FIN_042 = ("alice", "document", "fin-042", "read")


async def logged_in(user: str = "alice") -> Pdp:
    pdp = Pdp()
    await pdp.login(user)
    return pdp


async def test_a_repeat_is_served_from_the_cache_with_live_risk() -> None:
    pdp = await logged_in()
    first, second = await pdp.ask(*ALICE_FIN_042), await pdp.ask(*ALICE_FIN_042)
    assert first["decision"] == second["decision"] == "ALLOW"
    assert first["decision_id"] != second["decision_id"]  # every decision gets its own id
    assert [r.cache_hit for r in pdp.audit.records] == [False, True]
    assert pdp.subjects.lookups == 1  # the attribute cache served the second request
    session = await pdp.store.session_facts("s-alice")
    assert session is not None
    assert len(session.sensitive) == 2  # R6 counts cache hits too


async def test_policy_change_is_a_miss() -> None:
    pdp = await logged_in()
    assert (await pdp.ask(*ALICE_FIN_042))["decision"] == "ALLOW"
    pdp.runtime.swap(seed_release(exclude=("p2-department-documents",)), 2)  # a new generation
    decision = await pdp.ask(*ALICE_FIN_042)
    assert (decision["decision"], decision["reasons"]) == ("DENY", ["NO_APPLICABLE_POLICY"])


async def test_rollback_is_a_new_generation_too() -> None:
    pdp = await logged_in()
    pdp.runtime.swap(seed_release(exclude=("p2-department-documents",)), 2)
    assert (await pdp.ask(*ALICE_FIN_042))["decision"] == "DENY"
    pdp.runtime.swap(seed_release(), 3)  # rollback: the old release number, a new generation
    assert (await pdp.ask(*ALICE_FIN_042))["decision"] == "ALLOW"


async def test_risk_level_change_is_a_miss() -> None:
    pdp = await logged_in()
    assert (await pdp.ask(*ALICE_FIN_042))["decision"] == "ALLOW"
    # Six failures raise R1 to 40 for every session of alice: MEDIUM, another key. Then a login from Sao
    # Paulo on a new device adds R2 20 and R3 40 to that session: 100, CRITICAL.
    for i in range(6):
        await pdp.event(AuthEventType.LOGIN_FAILURE, "alice", at=pdp.clock.now - timedelta(seconds=30 + i))
    medium = await pdp.ask(*ALICE_FIN_042)
    assert (medium["risk"]["level"], medium["decision"]) == ("MEDIUM", "ALLOW")
    assert pdp.audit.records[-1].cache_hit is False
    await pdp.login(
        "alice", session="s-alice-2", ip=SAO_PAULO, device="dev-new", at=pdp.clock.now - timedelta(minutes=1)
    )
    critical = await pdp.ask(*ALICE_FIN_042, session="s-alice-2", ip=SAO_PAULO, device="dev-new")
    assert (critical["risk"]["level"], critical["decision"], critical["reasons"][-1]) == (
        "CRITICAL",
        "DENY",
        "RISK_CRITICAL",
    )


async def test_attribute_change_with_epoch_bump_is_a_miss() -> None:
    pdp = await logged_in()
    assert (await pdp.ask(*ALICE_FIN_042))["decision"] == "ALLOW"
    pdp.subjects.change("alice", employment_status=EmploymentStatus.TERMINATED)
    await pdp.caches.bump_epoch()  # what the seed loader does after every write
    decision = await pdp.ask(*ALICE_FIN_042)
    assert (decision["decision"], decision["reasons"]) == ("DENY", ["GUARDRAIL_DENY"])


async def test_attribute_change_without_epoch_bump_is_stale_until_the_attribute_ttl() -> None:
    """The documented gap: a direct database edit is not seen until the 300 s attribute TTL expires."""
    pdp = await logged_in()
    await pdp.ask(*ALICE_FIN_042)
    pdp.subjects.change("alice", employment_status=EmploymentStatus.TERMINATED)
    pdp.clock.now += timedelta(seconds=10)
    assert (await pdp.ask(*ALICE_FIN_042))["decision"] == "ALLOW"  # stale, within the documented bound
    pdp.clock.now += timedelta(seconds=300)
    assert (await pdp.ask(*ALICE_FIN_042))["decision"] == "DENY"


async def test_clock_dependent_decisions_are_never_cached() -> None:
    pdp = await logged_in("dave")
    assert (await pdp.ask("dave", "document", "fin-042", "read"))["decision"] == "ALLOW"
    assert pdp.audit.records[-1].detail["cache"] == "depends on the clock"
    pdp.clock.now += timedelta(hours=11, minutes=30)  # 21:30 Paris
    late = await pdp.ask("dave", "document", "fin-042", "read")
    assert (late["decision"], late["reasons"]) == ("DENY", ["GUARDRAIL_DENY"])


async def test_mfa_freshness_is_never_cached() -> None:
    pdp = await logged_in("bob")
    fresh = await pdp.ask("bob", "expense", "exp-1002", "approve", acr="mfa", auth_age=60)
    assert (fresh["decision"], fresh["reasons"][-1]) == ("ALLOW", "STEP_UP_SATISFIED")
    assert pdp.audit.records[-1].detail["cache"] == "satisfied by an MFA that will age"
    stale = await pdp.ask("bob", "expense", "exp-1002", "approve", acr="mfa", auth_age=1000)
    assert stale["decision"] == "STEP_UP"


async def test_logout_after_a_cached_allow_denies() -> None:
    pdp = await logged_in()
    await pdp.ask(*ALICE_FIN_042)
    await pdp.ask(*ALICE_FIN_042)
    await pdp.event(AuthEventType.LOGOUT, "alice", at=pdp.clock.now)
    assert (await pdp.ask(*ALICE_FIN_042))["reasons"] == ["SESSION_ENDED"]


async def test_high_sensitivity_and_break_glass_are_never_cached() -> None:
    pdp = await logged_in("bob")
    await pdp.ask("bob", "document", "fin-900", "read", acr="mfa", auth_age=60)
    await pdp.ask("bob", "document", "fin-900", "read", acr="mfa", auth_age=60)
    assert [r.cache_hit for r in pdp.audit.records] == [False, False]
    erin = await logged_in("erin")
    for _ in range(2):
        await erin.ask("erin", "ops_console", "ops-console-prod", "read", break_glass=True, ticket="INC-1")
    assert [r.cache_hit for r in erin.audit.records] == [False, False]


async def test_the_decision_ttl_is_30_seconds() -> None:
    pdp = await logged_in()
    await pdp.ask(*ALICE_FIN_042)
    pdp.clock.now += timedelta(seconds=29)
    await pdp.ask(*ALICE_FIN_042, auth_age=329)  # same auth_time: same request hash
    pdp.clock.now += timedelta(seconds=2)
    await pdp.ask(*ALICE_FIN_042, auth_age=331)
    assert [r.cache_hit for r in pdp.audit.records] == [False, True, False]
