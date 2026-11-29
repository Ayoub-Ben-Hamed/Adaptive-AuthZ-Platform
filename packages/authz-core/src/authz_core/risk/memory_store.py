"""In-memory ``RiskStateStore``: the simulator's sandbox, with the semantics of the Lua scripts."""

import dataclasses
from dataclasses import dataclass, field
from datetime import datetime

from authz_core.model.enums import AuthEventType
from authz_core.model.events import AuthEvent
from authz_core.risk.facts import Ip, LoginFact, SessionFacts, UserFacts
from authz_core.risk.ports import FAILURE_RETENTION, LOGINS_KEPT, SENSITIVE_RETENTION

T = AuthEventType


@dataclass
class _User:
    failures: dict[str, datetime] = field(default_factory=dict)
    devices: dict[str, datetime] = field(default_factory=dict)
    logins: dict[str, LoginFact] = field(default_factory=dict)


@dataclass
class _Session:
    user_id: str
    active: bool = True
    login_event: str | None = None
    login_at: datetime | None = None
    device_id: str | None = None
    ip: Ip | None = None
    ip_at: datetime | None = None
    recoveries: dict[str, datetime] = field(default_factory=dict)
    sensitive: dict[str, datetime] = field(default_factory=dict)


class InMemoryRiskStateStore:
    """Plain dictionaries; not shared between processes. Each ``apply`` runs without awaiting, so on one
    event loop it is as atomic as a Lua script."""

    def __init__(self) -> None:
        self._applied: set[str] = set()
        self._users: dict[str, _User] = {}
        self._sessions: dict[str, _Session] = {}

    async def apply(self, event: AuthEvent) -> bool:
        """Mirror of the scripts in ``authz_pdp/adapters/redis/lua``."""
        event_id = str(event.event_id)
        if event_id in self._applied:
            return False
        self._applied.add(event_id)
        user = self._users.setdefault(event.user_id, _User())
        at = event.occurred_at
        match event.type:
            case T.LOGIN_FAILURE | T.MFA_FAILURE:
                user.failures[event_id] = at
                _trim(user.failures, at - FAILURE_RETENTION)
            case T.LOGIN_SUCCESS:
                self._sessions[event.session_id] = _Session(
                    user_id=event.user_id,
                    login_event=event_id,
                    login_at=at,
                    device_id=event.device_id,
                    ip=event.ip,
                    ip_at=at,
                    recoveries=self._session(event).recoveries,
                    sensitive=self._session(event).sensitive,
                )
                user.logins[event_id] = LoginFact(event_id, event.session_id, event.ip, at)
                for old in sorted(user.logins.values(), key=lambda x: (x.at, x.event_id))[:-LOGINS_KEPT]:
                    del user.logins[old.event_id]
            case T.MFA_SUCCESS | T.STEP_UP_SUCCESS:
                self._session(event).recoveries[event_id] = at
                _prove(user, event.device_id, at)
            case T.DEVICE_REGISTRATION:
                _prove(user, event.device_id, at)
            case T.TOKEN_REFRESH:
                session = self._session(event)
                if session.ip_at is None or at > session.ip_at:  # latest wins, by event time
                    session.ip, session.ip_at = event.ip, at
            case T.SENSITIVE_ACTION:
                session = self._session(event)
                session.sensitive[event_id] = at
                _trim(session.sensitive, at - SENSITIVE_RETENTION)
            case T.LOGOUT:
                self._session(event).active = False
        return True

    def _session(self, event: AuthEvent) -> _Session:
        return self._sessions.setdefault(event.session_id, _Session(user_id=event.user_id))

    async def user_facts(self, user_id: str) -> UserFacts:
        """Snapshot of the user's facts, sorted by time."""
        user = self._users.get(user_id, _User())
        return UserFacts(
            user_id=user_id,
            failures=tuple(sorted(user.failures.values())),
            proven_devices=dict(user.devices),
            logins=tuple(sorted(user.logins.values(), key=lambda x: (x.at, x.event_id))),
        )

    async def session_facts(self, session_id: str) -> SessionFacts | None:
        """Snapshot of the session, or None."""
        s = self._sessions.get(session_id)
        if s is None:
            return None
        facts = SessionFacts(session_id=session_id, user_id=s.user_id, active=s.active)
        return dataclasses.replace(
            facts,
            login_event=s.login_event,
            login_at=s.login_at,
            device_id=s.device_id,
            ip=s.ip,
            ip_at=s.ip_at,
            recoveries=tuple(sorted(s.recoveries.values())),
            sensitive=tuple(sorted(s.sensitive.values())),
        )


def _trim(items: dict[str, datetime], cutoff: datetime) -> None:
    for key in [k for k, t in items.items() if t < cutoff]:
        del items[key]


def _prove(user: _User, device_id: str | None, at: datetime) -> None:
    if device_id is not None and (device_id not in user.devices or at > user.devices[device_id]):
        user.devices[device_id] = at
