"""Form bodies parsed by hand from a bounded body, CSRF tokens and the Origin check.

No ``python-multipart``: the demo only posts small URL-encoded forms, and parsing them here keeps the
size limit and the duplicate-field rule explicit.
"""

import hmac
from urllib.parse import parse_qs

from starlette.requests import Request

FORM_LIMIT = 16 * 1024
MAX_FIELDS = 32
FORM_TYPE = "application/x-www-form-urlencoded"


class FormError(Exception):
    """A request the app refuses before any business logic: wrong type, too large, bad CSRF or origin."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


async def read_form(request: Request) -> dict[str, str]:
    """Fields of a URL-encoded body; at most 16 KiB, 32 fields, each field once."""
    if request.headers.get("content-type", "").split(";")[0].strip() != FORM_TYPE:
        raise FormError(415, "expected a form")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > FORM_LIMIT:
            raise FormError(413, "form too large")
    try:
        parsed = parse_qs(
            body.decode("utf-8"), keep_blank_values=True, max_num_fields=MAX_FIELDS, errors="strict"
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise FormError(400, "malformed form") from exc
    if any(len(values) != 1 for values in parsed.values()):
        raise FormError(400, "a field appears twice")  # which copy would the check and the action read?
    return {name: values[0] for name, values in parsed.items()}


def check_origin(request: Request, public_origin: str) -> None:
    """A browser sends ``Origin`` on cross-site POSTs; when present it must be this app."""
    origin = request.headers.get("origin")
    if origin is not None and origin != public_origin:
        raise FormError(403, "cross-origin form")


def check_token(expected: str | None, given: str | None) -> None:
    """Synchronizer token check in constant time; a missing token on either side fails."""
    if not expected or not given or not hmac.compare_digest(expected.encode(), given.encode()):
        raise FormError(403, "missing or invalid CSRF token")
