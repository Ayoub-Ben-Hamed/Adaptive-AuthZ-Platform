"""The demo's user directory and password check (the identity side, separate from the PDP's PIP)."""

import asyncio
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from importlib.resources import files

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**14, 8, 1  # 16 MiB and tens of milliseconds per check


@dataclass(frozen=True, slots=True)
class User:
    """A directory entry. ``mfa_enrolled`` decides whether a step-up can be offered at all."""

    id: str
    display_name: str
    mfa_enrolled: bool


def load_users() -> dict[str, User]:
    """The seed users, from the package data (a drift test compares them with the PDP seed)."""
    raw = json.loads(files("authz_demo").joinpath("data/users.json").read_text(encoding="utf-8"))
    return {u["id"]: User(u["id"], u["display_name"], u["mfa_enrolled"]) for u in raw}


class PasswordCheck:
    """One shared demo password, stored only as a salted scrypt hash, compared in constant time."""

    def __init__(self, password: str) -> None:
        self._salt = os.urandom(16)
        self._hash = self._derive(password)

    def _derive(self, candidate: str) -> bytes:
        return hashlib.scrypt(candidate.encode(), salt=self._salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)

    async def verify(self, candidate: str) -> bool:
        """scrypt is CPU work: run it in a thread so the event loop keeps serving other requests."""
        derived = await asyncio.to_thread(self._derive, candidate)
        return hmac.compare_digest(derived, self._hash)
