"""``RiskStateStore`` on Redis: one Lua script per event type, so each event is applied atomically and
at most once (the script's first command claims the event id with ``SET NX``)."""

from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import Any

from redis.asyncio import Redis

from authz_core.model import AuthEvent, AuthEventType
from authz_core.risk.facts import LoginFact, SessionFacts, UserFacts
from authz_core.risk.ports import DEVICE_RETENTION, FAILURE_RETENTION, LOGINS_KEPT, SENSITIVE_RETENTION

T = AuthEventType
LUA = Path(__file__).with_name("lua")
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
MARKER_TTL = timedelta(hours=24)
SESSION_TTL = timedelta(hours=12)
LOGINS_TTL = timedelta(days=30)


def to_ms(at: datetime) -> int:
    """Integer milliseconds since the epoch (sorted-set score). Sub-millisecond precision is dropped."""
    return (at - EPOCH) // timedelta(milliseconds=1)


def from_ms(ms: float | bytes | str) -> datetime:
    """Inverse of ``to_ms``."""
    return EPOCH + timedelta(milliseconds=int(float(ms)))


def _seconds(span: timedelta) -> int:
    return int(span.total_seconds())


class Keys:
    """Every key the risk engine writes (architecture.md section 5.2)."""

    @staticmethod
    def marker(event_id: str) -> str:
        return f"risk:event:{event_id}"

    @staticmethod
    def failed(user: str) -> str:
        return f"risk:user:{user}:failed"

    @staticmethod
    def devices(user: str) -> str:
        return f"risk:user:{user}:devices"

    @staticmethod
    def logins(user: str) -> str:
        return f"risk:user:{user}:logins"

    @staticmethod
    def session(session: str) -> str:
        return f"risk:session:{session}"

    @staticmethod
    def recoveries(session: str) -> str:
        return f"risk:session:{session}:recoveries"

    @staticmethod
    def sensitive(session: str) -> str:
        return f"risk:session:{session}:sensitive"


def _decode(value: Any) -> str:
    return value.decode() if isinstance(value, bytes) else str(value)


class RedisRiskStateStore:
    """The live store. Scripts are registered once; redis-py retries with EVAL after ``NOSCRIPT``."""

    def __init__(self, redis: Redis) -> None:
        self._redis = redis
        preamble = (LUA / "_preamble.lua").read_text(encoding="utf-8")
        self._scripts = {
            name: redis.register_script(preamble + "\n" + (LUA / f"{name}.lua").read_text(encoding="utf-8"))
            for name in (
                "record_failure",
                "record_login",
                "record_recovery",
                "record_device",
                "record_refresh",
                "record_sensitive",
                "end_session",
            )
        }

    async def apply(self, event: AuthEvent) -> bool:
        """Run the event's script; False if the event id was applied before."""
        name, keys, args = self._call(event)
        event_id = str(event.event_id)
        result = await self._scripts[name](
            keys=[Keys.marker(event_id), *keys],
            args=[_seconds(MARKER_TTL), event_id, to_ms(event.occurred_at), *args],
        )
        return int(result) == 1

    def _call(self, e: AuthEvent) -> tuple[str, list[str], list[str | int]]:
        at = e.occurred_at
        device = e.device_id or ""
        session_ttl = _seconds(SESSION_TTL)
        match e.type:
            case T.LOGIN_FAILURE | T.MFA_FAILURE:
                cutoff = to_ms(at - FAILURE_RETENTION)
                return "record_failure", [Keys.failed(e.user_id)], [cutoff, _seconds(FAILURE_RETENTION)]
            case T.LOGIN_SUCCESS:
                return (
                    "record_login",
                    [Keys.session(e.session_id), Keys.logins(e.user_id)],
                    [
                        e.user_id,
                        e.session_id,
                        str(e.ip),
                        device,
                        session_ttl,
                        LOGINS_KEPT,
                        _seconds(LOGINS_TTL),
                    ],
                )
            case T.MFA_SUCCESS | T.STEP_UP_SUCCESS:
                return (
                    "record_recovery",
                    [Keys.session(e.session_id), Keys.recoveries(e.session_id), Keys.devices(e.user_id)],
                    [e.user_id, device, session_ttl, _seconds(DEVICE_RETENTION)],
                )
            case T.DEVICE_REGISTRATION:
                return "record_device", [Keys.devices(e.user_id)], [device, _seconds(DEVICE_RETENTION)]
            case T.TOKEN_REFRESH:
                return "record_refresh", [Keys.session(e.session_id)], [e.user_id, str(e.ip), session_ttl]
            case T.SENSITIVE_ACTION:
                return (
                    "record_sensitive",
                    [Keys.session(e.session_id), Keys.sensitive(e.session_id)],
                    [e.user_id, to_ms(at - SENSITIVE_RETENTION), session_ttl, _seconds(SENSITIVE_RETENTION)],
                )
            case T.LOGOUT:
                return "end_session", [Keys.session(e.session_id)], [e.user_id, session_ttl]
        raise ValueError(f"no script for {e.type}")  # pragma: no cover (the enum is closed)

    async def user_facts(self, user_id: str) -> UserFacts:
        """Read the user's keys in one MULTI, so a concurrent script cannot be half visible."""
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.zrange(Keys.failed(user_id), 0, -1, withscores=True)
            pipe.hgetall(Keys.devices(user_id))
            pipe.zrange(Keys.logins(user_id), 0, -1, withscores=True)
            failed, devices, logins = await pipe.execute()
        login_facts = []
        for member, score in logins:
            event_id, session_id, ip = _decode(member).split("|", 2)
            login_facts.append(LoginFact(event_id, session_id, ip_address(ip), from_ms(score)))
        return UserFacts(
            user_id=user_id,
            failures=tuple(sorted(from_ms(score) for _, score in failed)),
            proven_devices={_decode(k): from_ms(_decode(v)) for k, v in devices.items()},
            logins=tuple(sorted(login_facts, key=lambda x: (x.at, x.event_id))),
        )

    async def session_facts(self, session_id: str) -> SessionFacts | None:
        """Read the session's keys in one MULTI; None if the session hash does not exist."""
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.hgetall(Keys.session(session_id))
            pipe.zrange(Keys.recoveries(session_id), 0, -1, withscores=True)
            pipe.zrange(Keys.sensitive(session_id), 0, -1, withscores=True)
            raw, recoveries, sensitive = await pipe.execute()
        if not raw:
            return None
        h = {_decode(k): _decode(v) for k, v in raw.items()}
        return SessionFacts(
            session_id=session_id,
            user_id=h["user"],
            active=h.get("active") == "1",
            login_event=h.get("login_event"),
            login_at=from_ms(h["login_at"]) if "login_at" in h else None,
            device_id=h.get("device"),
            ip=ip_address(h["ip"]) if "ip" in h else None,
            ip_at=from_ms(h["ip_at"]) if "ip_at" in h else None,
            recoveries=tuple(sorted(from_ms(score) for _, score in recoveries)),
            sensitive=tuple(sorted(from_ms(score) for _, score in sensitive)),
        )
