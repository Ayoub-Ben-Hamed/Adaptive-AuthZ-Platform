"""HTTP Basic for the single admin (ADR-027): constant-time comparison, no cookies, fail closed."""

import base64
import binascii
import hashlib
import hmac

from fastapi import Request

from authz_pdp.api.errors import ApiError, ErrorCode
from authz_pdp.settings import Settings

CHALLENGE = {"WWW-Authenticate": 'Basic realm="authz-admin", charset="UTF-8"'}


def _digest(value: str) -> bytes:
    # Comparing digests keeps compare_digest's time independent of the input length as well.
    return hashlib.sha256(value.encode()).digest()


def check_credentials(settings: Settings, header: str | None) -> str | None:
    """The admin name if ``header`` carries the configured credentials, else None.

    Without configured credentials nobody is admin: a missing ``AUTHZ_ADMIN_PASSWORD`` never opens the PAP.
    """
    if settings.admin_user is None or settings.admin_password is None or header is None:
        return None
    scheme, _, encoded = header.partition(" ")
    if scheme.lower() != "basic" or not encoded:
        return None
    try:
        user, sep, password = base64.b64decode(encoded.strip(), validate=True).decode().partition(":")
    except binascii.Error, UnicodeDecodeError:
        return None
    if not sep:
        return None
    # Both comparisons always run (no short-circuit), so timing does not tell which part was wrong.
    user_ok = hmac.compare_digest(_digest(user), _digest(settings.admin_user))
    password_ok = hmac.compare_digest(_digest(password), _digest(settings.admin_password.get_secret_value()))
    return user if user_ok & password_ok else None


def require_admin(request: Request) -> str:
    """FastAPI dependency: the authenticated admin name, or 401 with a Basic challenge."""
    settings: Settings = request.app.state.settings
    user = check_credentials(settings, request.headers.get("authorization"))
    if user is None:
        raise ApiError(ErrorCode.UNAUTHENTICATED, "admin credentials required", headers=CHALLENGE)
    return user
