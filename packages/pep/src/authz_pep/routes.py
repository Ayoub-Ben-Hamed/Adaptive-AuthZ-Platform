"""Route declarations: every route says whether it is protected (and by which action on which resource),
public, or only needs a session. A route with no declaration, or with two, is an error."""

import re
from dataclasses import dataclass

RESOURCE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
"""The PDP's identifier format; anything else is refused locally (404) instead of becoming a PDP 400."""


@dataclass(frozen=True, slots=True, eq=False)
class Protect:
    """Ask the PDP for ``action`` on ``resource_type``; the id comes from the path parameter ``id_param``
    or is the fixed ``resource_id``. ``confirm`` is the GET page to return to after a step-up.

    ``eq=False``: declarations compare by identity, so the middleware-mode check can tell that the route
    the router ran is the one the middleware decided for."""

    action: str
    resource_type: str
    id_param: str | None = None
    resource_id: str | None = None
    confirm: str | None = None

    def __post_init__(self) -> None:
        if (self.id_param is None) == (self.resource_id is None):
            raise ValueError("give exactly one of id_param and resource_id")
        if self.resource_id is not None and not RESOURCE_ID.fullmatch(self.resource_id):
            raise ValueError("resource_id does not match the PDP identifier format")


@dataclass(frozen=True, slots=True, eq=False)
class Public:
    """No session and no decision needed. ``reason`` is required so every exception is justified in code."""

    reason: str


@dataclass(frozen=True, slots=True, eq=False)
class SessionOnly:
    """A session is needed, no decision (login-adjacent pages, the step-up challenge itself)."""

    reason: str


Declaration = Protect | Public | SessionOnly
