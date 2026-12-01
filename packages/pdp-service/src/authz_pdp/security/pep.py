"""PEP authentication (ADR-017, ADR-042): one API key per PEP; the key identifies the PEP."""

import hashlib
import hmac
import re

from pydantic import SecretStr

_PEP_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")


def parse_pep_keys(raw: SecretStr | None) -> list[tuple[str, bytes]]:
    """``"demo-app:<key>,batch:<key>"`` to (pep_id, SHA-256 of the key). Raises on a malformed entry."""
    if raw is None:
        return []
    entries: list[tuple[str, bytes]] = []
    for index, part in enumerate(raw.get_secret_value().split(",")):
        pep_id, sep, key = part.strip().partition(":")
        if not sep or not _PEP_ID.match(pep_id) or len(key) < 16:
            # Report the position only: a malformed entry may be the bare key itself.
            raise ValueError(
                f"AUTHZ_PEP_API_KEYS entry {index + 1} is malformed: expected id:key, key 16+ chars"
            )
        entries.append((pep_id, hashlib.sha256(key.encode()).digest()))
    if len({p for p, _ in entries}) != len(entries):
        raise ValueError("duplicate PEP id in AUTHZ_PEP_API_KEYS")
    return entries


def authenticate_pep(keys: list[tuple[str, bytes]], presented: str | None) -> str | None:
    """The PEP id whose key matches, else None. Every configured key is compared, with no early exit,
    so the response time does not reveal which PEP's key was close or how many keys exist."""
    if presented is None:
        return None
    digest = hashlib.sha256(presented.encode()).digest()
    found: str | None = None
    for pep_id, expected in keys:
        if hmac.compare_digest(digest, expected):
            found = pep_id
    return found
