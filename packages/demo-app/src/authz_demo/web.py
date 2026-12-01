"""The app container, per-request session loading, and response helpers shared by routes and PEP hooks."""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from importlib.resources import files
from typing import Any
from uuid import UUID

from fastapi.templating import Jinja2Templates
from starlette.requests import HTTPConnection, Request
from starlette.responses import JSONResponse, Response

from authz_demo.client_context import DEVICE_COOKIE, Network, connection_ip, verify_device
from authz_demo.content import Content
from authz_demo.events import EventEmitter, EventType
from authz_demo.mfa import Phones
from authz_demo.sessions import SESSION_COOKIE, Session, SessionStore
from authz_demo.settings import DemoSettings
from authz_demo.users import PasswordCheck, User

TEMPLATES = Jinja2Templates(directory=str(files("authz_demo").joinpath("templates")))
SCOPE_SESSION = "demo_session"
_MISSING = object()


@dataclass
class Demo:
    """Everything the routes and hooks share, stored on ``app.state.demo``."""

    settings: DemoSettings
    clock: Callable[[], datetime]
    sessions: SessionStore
    events: EventEmitter
    users: dict[str, User]
    passwords: PasswordCheck
    device_key: bytes
    proxies: tuple[Network, ...]
    content: Content
    phones: Phones = field(default_factory=Phones)
    feed_interval: float = 30.0  # seconds between re-checks of an open websocket


def demo(conn: HTTPConnection) -> Demo:
    """The container of the app serving this connection."""
    container: Demo = conn.app.state.demo
    return container


def load_session(conn: HTTPConnection) -> Session | None:
    """The caller's session, looked up once per request and cached in the ASGI scope, which both the PEP
    middleware and the route see (FastAPI's dependency cache does not reach the middleware)."""
    cached = conn.scope.get(SCOPE_SESSION, _MISSING)
    if isinstance(cached, Session) or cached is None:
        return cached
    session = demo(conn).sessions.get(conn.cookies.get(SESSION_COOKIE))
    conn.scope[SCOPE_SESSION] = session
    return session


def forget_session(conn: HTTPConnection) -> None:
    """After logout or termination, later code in this request must not see the old session."""
    conn.scope[SCOPE_SESSION] = None


def observed_ip(conn: HTTPConnection) -> str | None:
    """The client address this app believes (see ``client_context``), or the lab's simulated one."""
    from authz_demo.routes.lab import simulated_ip  # noqa: PLC0415 (lab imports this module)

    return simulated_ip(conn, connection_ip(conn, demo(conn).proxies))


def observed_device(conn: HTTPConnection) -> str | None:
    """The device id from the signed cookie, or None."""
    return verify_device(demo(conn).device_key, conn.cookies.get(DEVICE_COOKIE))


async def end_session(conn: HTTPConnection, session: Session) -> None:
    """Logout, ``TERMINATE_SESSION`` and MFA lockout: the token dies here, the PDP learns with LOGOUT."""
    app = demo(conn)
    app.sessions.end(session)
    forget_session(conn)
    event = app.events.build(
        EventType.LOGOUT, user_id=session.user_id, session_id=session.handle, ip=session.last_ip
    )
    await app.events.send(event)


async def record_completed_action(conn: HTTPConnection, session: Session, decision_id: UUID) -> None:
    """SENSITIVE_ACTION for an action that completed, with ``event_id = decision_id``. The PDP already
    counted the decision under that id (R6), so its Lua marker applies this once; the event history gains
    a row saying the action was carried out. Runs as a background task, after the response."""
    app = demo(conn)
    event = app.events.build(
        EventType.SENSITIVE_ACTION,
        user_id=session.user_id,
        session_id=session.handle,
        ip=session.last_ip,
        event_id=decision_id,
    )
    await app.events.send(event)


def wants_json(conn: HTTPConnection) -> bool:
    """Scripts and fetch calls ask for JSON; browsers navigating ask for HTML."""
    accept = conn.headers.get("accept", "")
    return "application/json" in accept and "text/html" not in accept


def problem(status: int, code: str, title: str, **extra: Any) -> JSONResponse:
    """RFC 9457 Problem Details, the same shape the PDP uses."""
    body = {"type": f"urn:demo:problem:{code.lower().replace('_', '-')}", "title": title, "status": status}
    body |= {"code": code, **extra}
    return JSONResponse(body, status_code=status, media_type="application/problem+json")


def page(request: Request, name: str, status: int = 200, **context: Any) -> Response:
    """Render a template; Jinja2Templates escapes HTML by default for ``.html`` files."""
    session = load_session(request)
    return TEMPLATES.TemplateResponse(
        request,
        name,
        {"session": session, "lab": demo(request).settings.lab_mode, **context},
        status_code=status,
    )


def set_session_cookie(response: Response, token: str, secure: bool) -> None:
    """``HttpOnly`` (no script access), ``SameSite=Lax`` (no cross-site POSTs carry it), path ``/``."""
    response.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="lax", secure=secure, path="/")


def clear_session_cookie(response: Response, secure: bool) -> None:
    """Expire the session cookie in the browser."""
    response.delete_cookie(SESSION_COOKIE, httponly=True, samesite="lax", secure=secure, path="/")
