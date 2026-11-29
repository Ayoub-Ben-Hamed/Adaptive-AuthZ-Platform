"""The six risk rules. Each returns a ``Contribution`` with its numbers in the reason, also at 0 points."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Protocol
from zoneinfo import ZoneInfo

from authz_core.model.entities import Subject
from authz_core.model.enums import EmploymentType
from authz_core.pip.ipintel import IpInfo, IpIntelligence, Location, NetworkType, Reputation
from authz_core.risk.facts import LoginFact, SessionFacts, UserFacts
from authz_core.risk.geo import haversine_km, speed_kmh
from authz_core.risk.settings import RiskSettings, band

type Detail = int | float | str


@dataclass(frozen=True, slots=True)
class Contribution:
    """Points one rule adds, a human reason with the numbers, and the numbers themselves."""

    rule: str
    points: int
    reason: str
    details: Mapping[str, Detail] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class RiskContext:
    """Everything a rule may read. ``now`` is the PDP clock (or the simulator's virtual time)."""

    user: UserFacts
    session: SessionFacts | None
    subject: Subject | None
    registered_devices: frozenset[str]
    ips: IpIntelligence
    now: datetime

    def recoveries(self) -> tuple[datetime, ...]:
        """Recovery times of the session up to ``now``."""
        if self.session is None:
            return ()
        return tuple(t for t in self.session.recoveries if t <= self.now)

    def is_service(self) -> bool:
        """Service accounts skip R2 and R4 and get higher R6 thresholds."""
        return self.subject is not None and self.subject.employment_type is EmploymentType.SERVICE


class RiskRule(Protocol):
    """One explainable signal."""

    id: str

    def contribution(self, ctx: RiskContext, settings: RiskSettings) -> Contribution: ...


def _in_window(times: tuple[datetime, ...], now: datetime, window: timedelta) -> list[datetime]:
    # (now - window, now]: an event exactly one window old has left it; a future fact is not counted yet.
    return [t for t in times if now - window < t <= now]


def _session(ctx: RiskContext, rule: str) -> SessionFacts | Contribution:
    """The active session, or the 0-point contribution that explains why the rule does not apply."""
    if ctx.session is None:
        return Contribution(rule, 0, "no session")
    if not ctx.session.active:
        return Contribution(rule, 0, "session ended")
    return ctx.session


class FailedAuthBurst:
    """R1: many failed password or MFA attempts for the user in 15 min, after the session's last recovery."""

    id = "R1"

    def contribution(self, ctx: RiskContext, settings: RiskSettings) -> Contribution:
        recoveries = ctx.recoveries()
        since = max(recoveries) if recoveries else None
        failures = [
            t
            for t in _in_window(ctx.user.failures, ctx.now, settings.r1_window)
            if since is None or t > since
        ]
        n = len(failures)
        points = band(n, settings.r1_bands)
        minutes = int(settings.r1_window.total_seconds() // 60)
        first = settings.r1_bands[0][0]
        reason = f"{n} failures in {minutes} min (threshold {first})"
        if since is not None:
            reason += ", counted after the last step-up"
        return Contribution(self.id, points, reason, {"failures": n, "window_min": minutes})


class NewDevice:
    """R2: the session's device is neither registered to the user nor proven with MFA in 90 days."""

    id = "R2"

    def contribution(self, ctx: RiskContext, settings: RiskSettings) -> Contribution:
        session = _session(ctx, self.id)
        if isinstance(session, Contribution):
            return session
        if ctx.is_service():
            return Contribution(self.id, 0, "service account: device rule skipped")
        device = session.device_id
        if device is None:
            return Contribution(self.id, settings.r2_points, "no device id", {"device": "none"})
        if device in ctx.registered_devices:
            return Contribution(self.id, 0, f"device {device} is registered", {"device": device})
        proven = ctx.user.proven_devices.get(device)
        if proven is not None and ctx.now - settings.device_memory <= proven <= ctx.now:
            days = (ctx.now - proven).days
            return Contribution(
                self.id, 0, f"device {device} proven with MFA {days} days ago", {"device": device}
            )
        detail = "never proven" if proven is None else f"last proven {(ctx.now - proven).days} days ago"
        return Contribution(self.id, settings.r2_points, f"device {device} {detail}", {"device": device})


class ImpossibleTravel:
    """R3: the session's login is too far from the user's previous login for the time between them."""

    id = "R3"

    def contribution(self, ctx: RiskContext, settings: RiskSettings) -> Contribution:
        session = _session(ctx, self.id)
        if isinstance(session, Contribution):
            return session
        login = next((x for x in ctx.user.logins if x.event_id == session.login_event), None)
        if login is None:
            return Contribution(self.id, 0, "no login recorded for this session")
        if _reliable(ctx.ips.lookup(login.ip)) is None:
            kind = ctx.ips.lookup(login.ip).network_type.value
            return Contribution(self.id, 0, f"login location not reliable ({kind})")
        # The latest other login up to this one whose location is reliable. Equal times count (two logins
        # at the same instant on two continents is infinite speed). Skipping VPN, hosting and unknown
        # logins means one VPN login in between cannot hide a jump between two real locations.
        earlier = (
            x
            for x in ctx.user.logins
            if x.at <= login.at and x.event_id != login.event_id and _reliable(ctx.ips.lookup(x.ip))
        )
        previous = max(earlier, key=lambda x: x.at, default=None)
        if previous is None:
            return Contribution(self.id, 0, "no earlier login from a reliable location")
        return self._travel(ctx, settings, previous, login)

    def _travel(
        self, ctx: RiskContext, s: RiskSettings, previous: LoginFact, login: LoginFact
    ) -> Contribution:
        a, b = ctx.ips.lookup(previous.ip), ctx.ips.lookup(login.ip)
        here, there = _reliable(a), _reliable(b)
        if here is None or there is None:
            kinds = f"{a.network_type.value} to {b.network_type.value}"
            return Contribution(self.id, 0, f"locations not comparable ({kinds})")
        km = haversine_km(here.lat, here.lon, there.lat, there.lon)
        seconds = (login.at - previous.at).total_seconds()
        kmh = speed_kmh(km, seconds)
        details: dict[str, Detail] = {
            "km": round(km),
            "hours": round(seconds / 3600, 2),
            "kmh": round(kmh) if kmh != float("inf") else "inf",
            "from": a.label,
            "to": b.label,
        }
        trip = f"{round(km)} km in {round(seconds / 60)} min ({details['kmh']} km/h)"
        if km <= s.r3_min_km or kmh <= s.r3_max_kmh:
            return Contribution(self.id, 0, f"{trip}: possible", details)
        points = _decayed(s, ctx.now - login.at)
        halvings = sum(1 for t in ctx.recoveries() if t >= login.at)
        points //= 2**halvings
        details |= {"halvings": halvings}
        suffix = f", halved {halvings} times by step-up" if halvings else ""
        return Contribution(self.id, points, f"{trip}: impossible{suffix}", details)


def _reliable(info: IpInfo) -> Location | None:
    """The location if it is where the user is: not VPN, hosting, Tor or unknown."""
    return info.location if info.network_type.geo_reliable else None


def _decayed(s: RiskSettings, age: timedelta) -> int:
    """Full points for ``r3_full_for``, then linear to 0 at ``r3_zero_at`` (floor)."""
    if age <= s.r3_full_for:
        return s.r3_points
    if age >= s.r3_zero_at:
        return 0
    remaining = (s.r3_zero_at - age) / (s.r3_zero_at - s.r3_full_for)
    return int(s.r3_points * remaining)


class UnusualHour:
    """R4: activity outside the subject's declared working hours, in the profile's time zone."""

    id = "R4"

    def contribution(self, ctx: RiskContext, settings: RiskSettings) -> Contribution:
        session = _session(ctx, self.id)
        if isinstance(session, Contribution):
            return session
        if ctx.is_service():
            return Contribution(self.id, 0, "service account: working hours not applied")
        hours = ctx.subject.working_hours if ctx.subject is not None else None
        if hours is None:
            return Contribution(self.id, 0, "no working hours declared")
        local = ctx.now.astimezone(ZoneInfo(hours.tz))
        at = f"{local:%H:%M} {hours.tz}"
        span = f"{hours.start:%H:%M}-{hours.end:%H:%M}"
        if hours.start <= local.time() < hours.end:
            return Contribution(self.id, 0, f"{at} inside {span}", {"local": f"{local:%H:%M}"})
        if ctx.recoveries():
            return Contribution(
                self.id, 0, f"{at} outside {span}, cleared by step-up", {"local": f"{local:%H:%M}"}
            )
        return Contribution(self.id, settings.r4_points, f"{at} outside {span}", {"local": f"{local:%H:%M}"})


class HighRiskNetwork:
    """R5: the session's current IP is Tor, has a bad reputation, or belongs to a hosting provider."""

    id = "R5"

    def contribution(self, ctx: RiskContext, settings: RiskSettings) -> Contribution:
        session = _session(ctx, self.id)
        if isinstance(session, Contribution):
            return session
        if session.ip is None:
            return Contribution(self.id, 0, "no IP recorded")
        info = ctx.ips.lookup(session.ip)
        details: dict[str, Detail] = {
            "ip": str(session.ip),
            "network": info.network_type.value,
            "reputation": info.reputation.value,
        }
        if info.network_type is NetworkType.TOR or info.reputation is Reputation.BAD:
            return Contribution(
                self.id, settings.r5_tor_or_bad, f"{info.label}: Tor or bad reputation", details
            )
        if info.network_type is NetworkType.HOSTING:
            return Contribution(self.id, settings.r5_hosting, f"{info.label}: hosting provider", details)
        return Contribution(self.id, 0, f"{info.label}: {info.network_type.value}", details)


class SensitiveVelocity:
    """R6: many requests on MEDIUM or HIGH resources in the last 5 minutes of the session."""

    id = "R6"

    def contribution(self, ctx: RiskContext, settings: RiskSettings) -> Contribution:
        session = _session(ctx, self.id)
        if isinstance(session, Contribution):
            return session
        n = len(_in_window(session.sensitive, ctx.now, settings.r6_window))
        multiplier = settings.r6_service_multiplier if ctx.is_service() else 1
        points = band(n, settings.r6_bands, multiplier)
        minutes = int(settings.r6_window.total_seconds() // 60)
        first = settings.r6_bands[0][0] * multiplier
        reason = f"{n} sensitive actions in {minutes} min (threshold {first})"
        return Contribution(self.id, points, reason, {"actions": n, "window_min": minutes})


RULES: tuple[RiskRule, ...] = (
    FailedAuthBurst(),
    NewDevice(),
    ImpossibleTravel(),
    UnusualHour(),
    HighRiskNetwork(),
    SensitiveVelocity(),
)
"""The rules in report order."""
