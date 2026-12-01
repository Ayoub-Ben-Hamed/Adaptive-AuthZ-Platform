"""Simulated MFA: one-time codes "sent" to a simulated phone, checked with limits.

| Limit | Value | Why |
|---|---|---|
| Code lifetime | 120 s | A code read over someone's shoulder is soon useless |
| Wrong answers per code | 3 | Guessing 6 digits needs about 500,000 tries; 3 keeps it at 1 in 333,333 |
| Wrong answers per session | 5, then the session ends | An IdP-style MFA lockout; each failure feeds R1 |
| Codes per pending step-up | 5 | A flood of prompts is the MFA-fatigue attack |
"""

import hashlib
import hmac
import secrets
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum

from authz_demo.sessions import Challenge, PendingStepUp, Session

CODE_TTL = timedelta(seconds=120)
PENDING_TTL = timedelta(minutes=5)
MAX_ATTEMPTS = 3
MAX_SESSION_FAILURES = 5
MAX_CODES = 5
INBOX_SIZE = 5


@dataclass(frozen=True)
class PhoneMessage:
    """What the simulated phone shows."""

    code: str
    issued_at: datetime
    purpose: str


@dataclass
class Phones:
    """The simulated phones of all users. Only the lab page reads them; codes are never logged."""

    inbox: dict[str, deque[PhoneMessage]] = field(default_factory=dict)

    def deliver(self, user_id: str, message: PhoneMessage) -> None:
        """Push a code to a user's phone (keeps the last five)."""
        self.inbox.setdefault(user_id, deque(maxlen=INBOX_SIZE)).appendleft(message)

    def latest(self, user_id: str) -> PhoneMessage | None:
        """The most recent message, as a test or the lab page sees it."""
        box = self.inbox.get(user_id)
        return box[0] if box else None


class Verdict(StrEnum):
    """Result of one code submission."""

    ACCEPTED = "accepted"
    WRONG = "wrong"  # attempts left on this code
    CODE_SPENT = "code_spent"  # third wrong answer: this code is gone
    LOCKED = "locked"  # fifth failure in the session: end it
    EXPIRED = "expired"  # code older than 120 s, or none issued


def _hash(challenge_id: str, code: str) -> str:
    return hmac.new(challenge_id.encode(), code.encode(), hashlib.sha256).hexdigest()


def live_pending(session: Session, pending_id: str, now: datetime) -> PendingStepUp | None:
    """The pending step-up if it belongs to this session and is younger than 5 minutes; an expired one
    is removed (abandoned flows leave nothing behind)."""
    pending = session.pending.get(pending_id)
    if pending is None:
        return None
    if now - pending.created_at > PENDING_TTL:
        del session.pending[pending_id]
        if session.challenge and session.challenge.pending_id == pending_id:
            session.challenge = None
        return None
    return pending


def issue(session: Session, pending: PendingStepUp, phones: Phones, now: datetime) -> bool:
    """Send a new code for ``pending``; False once five codes were sent for it."""
    if pending.codes_sent >= MAX_CODES:
        return False
    code = f"{secrets.randbelow(10**6):06d}"
    challenge_id = secrets.token_urlsafe(16)
    session.challenge = Challenge(challenge_id, pending.id, _hash(challenge_id, code), now)
    pending.codes_sent += 1
    phones.deliver(session.user_id, PhoneMessage(code, now, pending.purpose))
    return True


def check(session: Session, pending: PendingStepUp, code: str, now: datetime) -> Verdict:
    """Compare in constant time and update the counters; the caller sends the events."""
    challenge = session.challenge
    if challenge is None or challenge.pending_id != pending.id or now - challenge.issued_at > CODE_TTL:
        return Verdict.EXPIRED
    if hmac.compare_digest(_hash(challenge.id, code.strip()), challenge.code_hash):
        session.challenge = None
        return Verdict.ACCEPTED
    challenge.attempts += 1
    session.mfa_failures += 1
    if session.mfa_failures >= MAX_SESSION_FAILURES:
        return Verdict.LOCKED
    if challenge.attempts >= MAX_ATTEMPTS:
        session.challenge = None
        return Verdict.CODE_SPENT
    return Verdict.WRONG
