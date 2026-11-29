"""Each rule from the example sequences of risk-engine-design.md section 2 (S-3-01 to S-3-18), plus
aggregation, levels, decay, recovery and projection (S-3-19 to S-3-27)."""

import dataclasses
import json
from datetime import UTC, datetime, time, timedelta
from ipaddress import ip_address
from pathlib import Path

import pytest
from pydantic import TypeAdapter

from authz_core.model import EmploymentStatus, EmploymentType, RiskLevel, Sensitivity, Subject, WorkingHours
from authz_core.pip.ipintel import CidrTable, IpRange
from authz_core.risk.engine import assess
from authz_core.risk.facts import LoginFact, SessionFacts, UserFacts
from authz_core.risk.rules import (
    FailedAuthBurst,
    HighRiskNetwork,
    ImpossibleTravel,
    NewDevice,
    RiskContext,
    SensitiveVelocity,
    UnusualHour,
)
from authz_core.risk.settings import LevelThresholds, RiskSettings

SEED = Path(__file__).resolve().parents[4] / "packages" / "pdp-service" / "seed"
IPS = CidrTable(TypeAdapter(list[IpRange]).validate_json((SEED / "ip-intel.json").read_bytes()))
S = RiskSettings()
NOW = datetime(2026, 11, 23, 9, 0, tzinfo=UTC)  # Monday 10:00 Paris
OFFICE, HOME, VPN_NY, TOR = "198.51.100.10", "203.0.113.10", "198.51.100.130", "198.51.100.66"
SAO_PAULO, TOKYO, BERLIN, NEW_YORK = "203.0.113.30", "203.0.113.40", "203.0.113.20", "203.0.113.50"
LAGOS, HOSTING, UNKNOWN = "203.0.113.66", "203.0.113.200", "203.0.113.99"


def subject(
    user: str = "alice", kind: EmploymentType = EmploymentType.EMPLOYEE, tz: str = "Europe/Paris"
) -> Subject:
    return Subject(
        id=user,
        display_name=user,
        department="finance",
        employment_type=kind,
        employment_status=EmploymentStatus.ACTIVE,
        clearance=Sensitivity.MEDIUM,
        mfa_enrolled=kind is not EmploymentType.SERVICE,
        groups=frozenset(),
        working_hours=None
        if kind is EmploymentType.SERVICE
        else WorkingHours(tz=tz, start=time(7), end=time(20)),
    )


def minutes(*offsets: float) -> tuple[datetime, ...]:
    """Times ``offset`` minutes before NOW."""
    return tuple(NOW - timedelta(minutes=m) for m in offsets)


def ctx(
    *,
    failures: tuple[datetime, ...] = (),
    proven: dict[str, datetime] | None = None,
    logins: tuple[LoginFact, ...] = (),
    device: str | None = "dev-alice-laptop",
    ip: str = OFFICE,
    recoveries: tuple[datetime, ...] = (),
    sensitive: tuple[datetime, ...] = (),
    who: Subject | None = None,
    active: bool = True,
    session: bool = True,
    now: datetime = NOW,
    login_event: str | None = None,
) -> RiskContext:
    facts = SessionFacts(
        session_id="s-1",
        user_id="alice",
        active=active,
        login_event=login_event or (logins[-1].event_id if logins else None),
        login_at=logins[-1].at if logins else None,
        device_id=device,
        ip=ip_address(ip),
        ip_at=now,
        recoveries=recoveries,
        sensitive=sensitive,
    )
    return RiskContext(
        user=UserFacts("alice", failures, proven or {}, logins),
        session=facts if session else None,
        subject=who or subject(),
        registered_devices=frozenset({"dev-alice-laptop"}),
        ips=IPS,
        now=now,
    )


def login(event: str, ip: str, at: datetime, session: str = "s-1") -> LoginFact:
    return LoginFact(event, session, ip_address(ip), at)


# R1 failed authentication burst ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("failures", "recoveries", "points"),
    [
        (minutes(1.5, 1.2, 0.9, 0.6, 0.3), (), 25),  # 5 failures in 90 s, then success
        (minutes(*[i * 0.4 for i in range(12)]), (), 60),  # 12 in 5 min
        (minutes(3, 2, 1, 0.5), (), 25),  # 4 MFA failures (push bombing)
        (minutes(2, 1), (), 0),  # 2 typos
        (minutes(40, 30, 20, 10), (), 0),  # spread over 40 min: only 1 in the window
        (minutes(5, 4, 3, 2, 1), minutes(0.5), 0),  # step-up in this session resets
        (minutes(15, 14, 13), (), 0),  # exactly 15 min old has left the window: 2 remain
        (minutes(*range(9, 0, -1)), (), 40),  # 9 failures: band 6 to 9
    ],
    ids=["5-in-90s", "12-in-5min", "4-mfa", "2-typos", "spread", "reset", "window-edge", "9"],
)
def test_r1(failures: tuple[datetime, ...], recoveries: tuple[datetime, ...], points: int) -> None:
    c = FailedAuthBurst().contribution(ctx(failures=failures, recoveries=recoveries), S)
    assert c.points == points
    assert str(c.details["failures"]) in c.reason


def test_r1_is_per_user_also_without_a_session() -> None:
    assert FailedAuthBurst().contribution(ctx(failures=minutes(3, 2, 1), session=False), S).points == 25


# R2 new device -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("device", "proven", "who", "points"),
    [
        ("dev-new", {}, None, 20),  # password-only login from a new device
        (None, {}, None, 20),  # no device id at all
        ("dev-new", {"dev-new": NOW - timedelta(days=120)}, None, 20),  # proof expired
        ("dev-alice-laptop", {}, None, 0),  # registered
        ("dev-new", {"dev-new": NOW - timedelta(minutes=5)}, None, 0),  # MFA at login on this device
        ("dev-new", {"dev-new": NOW - timedelta(days=89)}, None, 0),  # within 90 days
        ("dev-new", {}, subject("svc-reporting", EmploymentType.SERVICE), 0),  # service account
    ],
    ids=["new", "none", "expired", "registered", "mfa", "89-days", "service"],
)
def test_r2(device: str | None, proven: dict[str, datetime], who: Subject | None, points: int) -> None:
    assert NewDevice().contribution(ctx(device=device, proven=proven, who=who), S).points == points


# R3 impossible travel --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("first", "second", "gap", "points"),
    [
        (OFFICE, SAO_PAULO, timedelta(minutes=90), 40),  # 9,400 km in 90 min
        (HOME, NEW_YORK, timedelta(hours=1), 40),  # 5,837 km in 1 h
        (BERLIN, SAO_PAULO, timedelta(hours=2), 40),  # about 10,000 km in 2 h
        (OFFICE, SAO_PAULO, timedelta(0), 40),  # same instant: infinite speed
        (OFFICE, TOKYO, timedelta(hours=14), 0),  # 694 km/h: a flight
        (OFFICE, BERLIN, timedelta(hours=1), 0),  # 878 km/h: possible
        (OFFICE, VPN_NY, timedelta(minutes=10), 0),  # VPN egress is not the user's location
        (OFFICE, HOSTING, timedelta(minutes=10), 0),  # hosting: not comparable
        (OFFICE, UNKNOWN, timedelta(minutes=10), 0),  # unknown: not comparable
    ],
    ids=[
        "sao-paulo",
        "new-york",
        "berlin-sao-paulo",
        "same-instant",
        "tokyo",
        "berlin",
        "vpn",
        "hosting",
        "unknown",
    ],
)
def test_r3(first: str, second: str, gap: timedelta, points: int) -> None:
    logins = (login("e1", first, NOW - gap, "s-0"), login("e2", second, NOW))
    assert ImpossibleTravel().contribution(ctx(logins=logins, ip=second), S).points == points


def test_r3_threshold_500_km_is_exclusive() -> None:
    def table(km: float) -> CidrTable:
        # 1 degree of latitude is 111.195 km on the mean sphere.
        rows = [
            {
                "cidr": "203.0.113.1/32",
                "network_type": "RESIDENTIAL",
                "label": "a",
                "country": "FR",
                "lat": 0.0,
                "lon": 0.0,
            },
            {
                "cidr": "203.0.113.2/32",
                "network_type": "RESIDENTIAL",
                "label": "b",
                "country": "FR",
                "lat": km / 111.19508,
                "lon": 0.0,
            },
        ]
        return CidrTable(TypeAdapter(list[IpRange]).validate_json(json.dumps(rows)))

    logins = (login("e1", "203.0.113.1", NOW, "s-0"), login("e2", "203.0.113.2", NOW))
    for km, points in ((499.0, 0), (501.0, 40)):
        context = dataclasses.replace(ctx(logins=logins, ip="203.0.113.2"), ips=table(km))
        assert ImpossibleTravel().contribution(context, S).points == points, km


@pytest.mark.parametrize(
    ("age", "points"),
    [(timedelta(hours=2), 40), (timedelta(hours=3), 33), (timedelta(hours=5), 20), (timedelta(hours=8), 0)],
    ids=["2h", "3h", "5h", "8h"],
)
def test_r3_decay(age: timedelta, points: int) -> None:
    logins = (
        login("e1", OFFICE, NOW - age - timedelta(minutes=30), "s-0"),
        login("e2", SAO_PAULO, NOW - age),
    )
    assert ImpossibleTravel().contribution(ctx(logins=logins, ip=SAO_PAULO), S).points == points


def test_r3_each_step_up_after_the_login_halves_it() -> None:
    logins = (
        login("e1", OFFICE, NOW - timedelta(minutes=90), "s-0"),
        login("e2", SAO_PAULO, NOW - timedelta(minutes=30)),
    )
    before_login = NOW - timedelta(minutes=40)
    for recoveries, points in (((), 40), (minutes(20), 20), (minutes(20, 10), 10), ((before_login,), 40)):
        assert (
            ImpossibleTravel().contribution(ctx(logins=logins, ip=SAO_PAULO, recoveries=recoveries), S).points
            == points
        )


def test_r3_a_vpn_login_in_between_does_not_hide_the_jump() -> None:
    logins = (
        login("e1", OFFICE, NOW - timedelta(minutes=30), "s-0"),
        login("e2", VPN_NY, NOW - timedelta(minutes=20), "s-2"),
        login("e3", SAO_PAULO, NOW),
    )
    contribution = ImpossibleTravel().contribution(ctx(logins=logins, ip=SAO_PAULO), S)
    assert (contribution.points, contribution.details["from"]) == (40, "Paris office")


def test_r3_only_the_session_s_own_login_counts() -> None:
    """alice's own session (the first login) is not flagged by the attacker's later login."""
    logins = (
        login("e1", OFFICE, NOW - timedelta(minutes=30), "s-1"),
        login("e2", SAO_PAULO, NOW, "s-attacker"),
    )
    assert ImpossibleTravel().contribution(ctx(logins=logins, login_event="e1"), S).points == 0


# R4 unusual hour -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("now", "who", "recoveries", "points"),
    [
        (datetime(2026, 11, 23, 21, 30, tzinfo=UTC), None, (), 10),  # 22:30 Paris
        (datetime(2026, 11, 23, 4, 45, tzinfo=UTC), None, (), 10),  # 05:45 Paris
        (datetime(2026, 11, 23, 6, 0, tzinfo=UTC), None, (), 0),  # 07:00 Paris: start included
        (datetime(2026, 11, 23, 18, 59, tzinfo=UTC), None, (), 0),  # 19:59 Paris
        (datetime(2026, 11, 23, 19, 0, tzinfo=UTC), None, (), 10),  # 20:00 Paris: end excluded
        (datetime(2026, 11, 23, 20, 0, tzinfo=UTC), subject("bob"), (), 10),  # 15:00 in New York, 21:00 Paris
        (datetime(2026, 11, 23, 2, 0, tzinfo=UTC), subject("svc", EmploymentType.SERVICE), (), 0),
        (datetime(2026, 11, 23, 21, 30, tzinfo=UTC), None, (datetime(2026, 11, 23, 21, 0, tzinfo=UTC),), 0),
        (datetime(2026, 3, 30, 5, 30, tzinfo=UTC), None, (), 0),  # 07:30 CEST after the DST start
        (datetime(2026, 10, 26, 5, 30, tzinfo=UTC), None, (), 10),  # 06:30 CET after the DST end
    ],
    ids=[
        "22:30",
        "05:45",
        "07:00",
        "19:59",
        "20:00",
        "traveler",
        "service",
        "after-step-up",
        "dst-start",
        "dst-end",
    ],
)
def test_r4(now: datetime, who: Subject | None, recoveries: tuple[datetime, ...], points: int) -> None:
    assert UnusualHour().contribution(ctx(now=now, who=who, recoveries=recoveries), S).points == points


# R5 high-risk network ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ip", "points"),
    [(TOR, 30), (LAGOS, 30), (HOSTING, 20), (OFFICE, 0), (VPN_NY, 0), (HOME, 0), (UNKNOWN, 0)],
    ids=["tor", "bad-reputation", "hosting", "office", "vpn", "home", "unknown"],
)
def test_r5(ip: str, points: int) -> None:
    assert HighRiskNetwork().contribution(ctx(ip=ip), S).points == points


def test_r5_is_not_cleared_by_step_up() -> None:
    assert HighRiskNetwork().contribution(ctx(ip=TOR, recoveries=minutes(1)), S).points == 30


# R6 sensitive-action velocity ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("actions", "who", "points"),
    [
        (minutes(*[i * 0.25 for i in range(12)]), None, 20),  # 12 in 3 min
        (minutes(*[i * 0.04 for i in range(25)]), None, 40),  # 25 in 1 min
        (minutes(*[i * 0.11 for i in range(35)]), None, 60),  # 35 in 4 min
        (minutes(*[i * 0.5 for i in range(9)]), None, 0),  # 9 in 5 min
        (minutes(*[i * 1.3 for i in range(15)]), None, 0),  # 15 over 20 min: 4 in the window
        (minutes(*[i * 0.2 for i in range(25)]), subject("svc", EmploymentType.SERVICE), 0),  # x10
        (minutes(*[i * 0.04 for i in range(100)]), subject("svc", EmploymentType.SERVICE), 20),
    ],
    ids=["12-in-3min", "25-in-1min", "35-in-4min", "9", "spread", "service-25", "service-100"],
)
def test_r6(actions: tuple[datetime, ...], who: Subject | None, points: int) -> None:
    assert SensitiveVelocity().contribution(ctx(sensitive=actions, who=who), S).points == points


# Aggregation, levels, recovery, projection ------------------------------------------------------------


def test_cap_at_100_and_every_rule_is_explained() -> None:
    night = datetime(2026, 11, 23, 1, 0, tzinfo=UTC)  # 02:00 Paris
    failures = tuple(night - timedelta(seconds=30 * i) for i in range(14))
    result = assess(ctx(failures=failures, device=None, ip=HOSTING, now=night))
    assert result.points() == {"R1": 60, "R2": 20, "R4": 10, "R5": 20}
    assert (result.score, result.level) == (100, RiskLevel.CRITICAL)
    assert [c.rule for c in result.contributions] == ["R1", "R2", "R3", "R4", "R5", "R6"]
    assert all(c.reason for c in result.contributions)


@pytest.mark.parametrize(
    ("score", "level"),
    [
        (0, "LOW"),
        (29, "LOW"),
        (30, "MEDIUM"),
        (59, "MEDIUM"),
        (60, "HIGH"),
        (84, "HIGH"),
        (85, "CRITICAL"),
        (100, "CRITICAL"),
    ],
)
def test_level_boundaries(score: int, level: str) -> None:
    assert LevelThresholds().level(score).value == level


@pytest.mark.parametrize("values", [(60, 30, 85), (30, 60, 60), (0, 60, 85), (30, 60, 101)])
def test_thresholds_must_ascend_within_range(values: tuple[int, int, int]) -> None:
    with pytest.raises(ValueError, match="ascending"):
        LevelThresholds(*values)


def test_projection_after_step_up() -> None:
    """R2 20 + R3 40 = 60 HIGH; after a step-up the device is proven and R3 halved: 20 LOW."""
    logins = (login("e1", OFFICE, NOW - timedelta(minutes=90), "s-0"), login("e2", SAO_PAULO, NOW))
    result = assess(ctx(logins=logins, ip=SAO_PAULO, device="dev-new"))
    assert (result.score, result.level, result.points()) == (60, RiskLevel.HIGH, {"R2": 20, "R3": 40})
    assert (result.projected_score, result.projected_level) == (20, RiskLevel.LOW)
    real = assess(
        ctx(logins=logins, ip=SAO_PAULO, device="dev-new", recoveries=(NOW,), proven={"dev-new": NOW})
    )
    assert real.score == result.projected_score


def test_step_up_does_not_reduce_network_or_velocity() -> None:
    result = assess(ctx(ip=TOR, sensitive=minutes(*[i * 0.1 for i in range(30)])))
    assert (result.score, result.projected_score) == (90, 90)


def test_an_ended_session_keeps_only_user_level_risk() -> None:
    result = assess(ctx(failures=minutes(3, 2, 1), device=None, ip=TOR, active=False))
    assert (result.points(), result.session_active) == ({"R1": 25}, False)
    assert assess(ctx(session=False)).session_id is None
