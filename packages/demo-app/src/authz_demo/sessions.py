"""Server-side sessions: an opaque cookie token, a separate public handle, idle and absolute limits.

The store holds authentication facts (who, ``acr``, ``auth_time``) and pending step-ups, never an
authorization decision: every protected request is decided by the PDP again.
"""

import hashlib
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

SESSION_COOKIE = "demo_session"

Clock = Callable[[], datetime]


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class PendingStepUp:
    """A STEP_UP the user has not completed yet. ``return_path`` is stored here, never read from a URL."""

    id: str
    acr: str
    max_age: int
    return_path: str
    created_at: datetime
    purpose: str = "step_up"  # or "login": an MFA the user asked for, reported as MFA_SUCCESS
    codes_sent: int = 0


@dataclass
class Challenge:
    """One simulated MFA code: only its hash is kept; ``attempts`` counts wrong answers."""

    id: str
    pending_id: str
    code_hash: str
    issued_at: datetime
    attempts: int = 0


@dataclass
class BreakGlass:
    """An emergency declared by the user with an incident ticket, valid until ``until``."""

    ticket_id: str
    until: datetime


@dataclass
class Session:
    """One signed-in browser. ``handle`` is what the PDP and the events see; the cookie token is not."""

    handle: str
    user_id: str
    acr: str
    auth_time: datetime
    created_at: datetime
    last_seen: datetime
    last_ip: str
    csrf_token: str
    break_glass: BreakGlass | None = None
    pending: dict[str, PendingStepUp] = field(default_factory=dict)
    challenge: Challenge | None = None
    mfa_failures: int = 0


class SessionLimitError(RuntimeError):
    """The store is full of live sessions (a login flood); new logins are refused."""


class SessionStore:
    """In-memory store keyed by the SHA-256 of the cookie token, so a memory dump holds no usable token."""

    def __init__(self, clock: Clock, idle: timedelta, absolute: timedelta, capacity: int = 10_000) -> None:
        self._clock = clock
        self._idle = idle
        self._absolute = absolute
        self._capacity = capacity
        self._by_digest: dict[str, Session] = {}
        self._digest_of: dict[str, str] = {}  # handle -> digest, to end a session without its token

    def create(self, user_id: str, acr: str, auth_time: datetime, ip: str) -> tuple[str, Session]:
        """A new session with a fresh token and handle (never reuse a pre-login id: session fixation)."""
        if len(self._by_digest) >= self._capacity:
            self._purge()
            if len(self._by_digest) >= self._capacity:
                raise SessionLimitError("session store full")
        now = self._clock()
        token = secrets.token_urlsafe(32)
        session = Session(
            handle=f"s-{secrets.token_hex(8)}",
            user_id=user_id,
            acr=acr,
            auth_time=auth_time,
            created_at=now,
            last_seen=now,
            last_ip=ip,
            csrf_token=secrets.token_urlsafe(32),
        )
        self._by_digest[_digest(token)] = session
        self._digest_of[session.handle] = _digest(token)
        return token, session

    def get(self, token: str | None) -> Session | None:
        """The live session for a cookie token; expired sessions are removed and return None."""
        if not token:
            return None
        session = self._by_digest.get(_digest(token))
        if session is None:
            return None
        now = self._clock()
        if self._expired(session, now):
            self.end(session)
            return None
        session.last_seen = now
        return session

    def rotate(self, session: Session) -> str:
        """Issue a new token for the same session (after a privilege change); the old token stops working."""
        old = self._digest_of[session.handle]
        token = secrets.token_urlsafe(32)
        del self._by_digest[old]
        self._by_digest[_digest(token)] = session
        self._digest_of[session.handle] = _digest(token)
        session.csrf_token = secrets.token_urlsafe(32)
        return token

    def end(self, session: Session) -> None:
        """Remove the session; its token is useless from now on."""
        digest = self._digest_of.pop(session.handle, None)
        if digest is not None:
            self._by_digest.pop(digest, None)

    def __len__(self) -> int:
        return len(self._by_digest)

    def _expired(self, session: Session, now: datetime) -> bool:
        return now - session.last_seen > self._idle or now - session.created_at > self._absolute

    def _purge(self) -> None:
        now = self._clock()
        for session in [s for s in self._by_digest.values() if self._expired(s, now)]:
            self.end(session)
