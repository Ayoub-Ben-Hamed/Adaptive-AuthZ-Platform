"""HTTP Basic for the admin (ADR-027) and the auditor (Module 6, plan A11): constant-time comparison, no
cookies, fail closed. The auditor reads the audit and the dashboard and cannot touch policies; the admin
may also read the audit."""

import base64
import binascii
import hashlib
import hmac

from fastapi import Request
from pydantic import SecretStr

from authz_pdp.api.errors import ApiError, ErrorCode
from authz_pdp.settings import Settings

CHALLENGE = {"WWW-Authenticate": 'Basic realm="authz-admin", charset="UTF-8"'}


def _digest(value: str) -> bytes:
    # Comparing digests keeps compare_digest's time independent of the input length as well.
    return hashlib.sha256(value.encode()).digest()


def _basic(header: str | None) -> tuple[str, str] | None:
    """User and password from a Basic header, or None if it is not one."""
    if header is None:
        return None
    scheme, _, encoded = header.partition(" ")
    if scheme.lower() != "basic" or not encoded:
        return None
    try:
        user, sep, password = base64.b64decode(encoded.strip(), validate=True).decode().partition(":")
    except binascii.Error, UnicodeDecodeError:
        return None
    return (user, password) if sep else None


def _matches(given: tuple[str, str], user: str | None, password: SecretStr | None) -> bool:
    """Without configured credentials nobody matches: a missing password never opens an API."""
    if user is None or password is None:
        return False
    # Both comparisons always run (no short-circuit), so timing does not tell which part was wrong.
    user_ok = hmac.compare_digest(_digest(given[0]), _digest(user))
    password_ok = hmac.compare_digest(_digest(given[1]), _digest(password.get_secret_value()))
    return user_ok & password_ok


def check_credentials(settings: Settings, header: str | None) -> str | None:
    """The admin name if ``header`` carries the configured admin credentials, else None."""
    given = _basic(header)
    if given is None or not _matches(given, settings.admin_user, settings.admin_password):
        return None
    return given[0]


def check_reader(settings: Settings, header: str | None) -> str | None:
    """The auditor's or the admin's name if ``header`` carries either's credentials, else None. Both
    comparisons run, so the timing does not tell which role a guessed name belongs to."""
    given = _basic(header)
    if given is None:
        return None
    auditor = _matches(given, settings.auditor_user, settings.auditor_password)
    admin = _matches(given, settings.admin_user, settings.admin_password)
    return given[0] if auditor | admin else None


def require_admin(request: Request) -> str:
    """FastAPI dependency: the authenticated admin name, or 401 with a Basic challenge."""
    settings: Settings = request.app.state.settings
    user = check_credentials(settings, request.headers.get("authorization"))
    if user is None:
        raise ApiError(ErrorCode.UNAUTHENTICATED, "admin credentials required", headers=CHALLENGE)
    return user


UNSAFE = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def refuse_cross_site(request: Request) -> None:
    """FastAPI dependency of the admin APIs: a browser caches Basic credentials and would attach them to a
    request another site makes it send (CSRF). Writes from a page of another origin are refused: the
    browser says so in ``Sec-Fetch-Site`` or ``Origin``. Clients that are not browsers send neither."""
    if request.method not in UNSAFE:
        return
    site = request.headers.get("sec-fetch-site")
    origin = request.headers.get("origin")
    own = f"{request.url.scheme}://{request.url.netloc}"
    if site in ("cross-site", "same-site") or (origin is not None and origin != own):
        raise ApiError(ErrorCode.FORBIDDEN, "admin writes must come from this origin")


READER_CHALLENGE = {"WWW-Authenticate": 'Basic realm="authz-audit", charset="UTF-8"'}


def require_reader(request: Request) -> str:
    """FastAPI dependency for the audit API and the dashboard: auditor or admin, or 401."""
    settings: Settings = request.app.state.settings
    user = check_reader(settings, request.headers.get("authorization"))
    if user is None:
        raise ApiError(
            ErrorCode.UNAUTHENTICATED, "auditor or admin credentials required", headers=READER_CHALLENGE
        )
    return user
