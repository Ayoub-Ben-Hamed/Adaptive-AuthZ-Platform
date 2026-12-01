"""Sign-in and sign-out: password check, login CSRF, session creation, LOGIN_* and LOGOUT events."""

import secrets
from typing import Annotated

import structlog
from fastapi import APIRouter, Depends, Request
from starlette.responses import RedirectResponse, Response

from authz_demo.client_context import user_agent
from authz_demo.events import Delivery, EventType
from authz_demo.forms import check_origin, check_token, read_form
from authz_demo.sessions import Session, SessionLimitError
from authz_demo.web import (
    clear_session_cookie,
    demo,
    forget_session,
    load_session,
    observed_device,
    observed_ip,
    page,
    set_session_cookie,
)
from authz_pep import Pep

log = structlog.get_logger("authz_demo.auth")

LOGIN_CSRF_COOKIE = "demo_login_csrf"


async def current_session(request: Request) -> Session:
    """The caller's session for endpoints behind a session-only or protected declaration (the PEP already
    refused requests without one). Resolved once per request even if several dependencies ask for it."""
    session = load_session(request)
    if session is None:  # pragma: no cover (the guard runs first)
        raise RuntimeError("session-only route reached without a session")
    return session


CurrentSession = Annotated[Session, Depends(current_session)]


async def session_form(request: Request, session: CurrentSession) -> dict[str, str]:
    """The posted form of a signed-in user, after the Origin and CSRF checks."""
    check_origin(request, demo(request).settings.public_origin)
    form = await read_form(request)
    check_token(session.csrf_token, form.get("csrf"))
    return form


SessionForm = Annotated[dict[str, str], Depends(session_form)]


def build(pep: Pep) -> APIRouter:
    """Routes of the sign-in flow."""
    router = APIRouter()

    @router.get("/login", dependencies=[pep.public("sign-in form")])
    async def login_form(request: Request, ended: int = 0) -> Response:
        token = secrets.token_urlsafe(32)
        response = page(request, "login.html", csrf=token, ended=bool(ended))
        response.set_cookie(
            LOGIN_CSRF_COOKIE,
            token,
            httponly=True,
            samesite="strict",
            secure=demo(request).settings.cookie_secure,
        )
        return response

    @router.post("/login", dependencies=[pep.public("sign-in submission")])
    async def login(request: Request) -> Response:
        app = demo(request)
        check_origin(request, app.settings.public_origin)
        form = await read_form(request)
        # Login CSRF: a double-submit token, since there is no session yet to hold a synchronizer token.
        check_token(request.cookies.get(LOGIN_CSRF_COOKIE), form.get("csrf"))
        username, password = form.get("username", ""), form.get("password", "")
        user = app.users.get(username)
        valid = await app.passwords.verify(password)  # always, so unknown users take as long as known ones
        ip, device = observed_ip(request), observed_device(request)
        if ip is None:
            return page(request, "unavailable.html", 503)
        if user is None or not valid:
            if user is not None:  # events only for real accounts: random names must not create risk state
                event = app.events.build(
                    EventType.LOGIN_FAILURE,
                    user_id=user.id,
                    session_id=f"pre-{secrets.token_hex(8)}",
                    ip=ip,
                    device_id=device,
                    user_agent=user_agent(request),
                )
                await app.events.send(event)
            log.info("login_failed", known_user=user is not None)
            token = secrets.token_urlsafe(32)
            response = page(request, "login.html", 401, csrf=token, error=True)
            response.set_cookie(
                LOGIN_CSRF_COOKIE, token, httponly=True, samesite="strict", secure=app.settings.cookie_secure
            )
            return response
        try:
            token, session = app.sessions.create(user.id, "pwd", app.clock(), ip)
        except SessionLimitError:
            return page(request, "unavailable.html", 503)
        event = app.events.build(
            EventType.LOGIN_SUCCESS,
            user_id=user.id,
            session_id=session.handle,
            ip=ip,
            device_id=device,
            user_agent=user_agent(request),
        )
        # Awaited: the PDP denies sessions it has no login for (SESSION_UNKNOWN), so a session the risk
        # engine never heard of would only produce denials.
        if await app.events.send_now(event) is not Delivery.DELIVERED:
            app.sessions.end(session)
            log.warning("login_not_recorded", user=user.id)
            return page(request, "unavailable.html", 503)
        log.info("login", user=user.id, session=session.handle)
        response = RedirectResponse("/", status_code=303)
        set_session_cookie(response, token, app.settings.cookie_secure)
        response.delete_cookie(LOGIN_CSRF_COOKIE)
        return response

    @router.post("/logout", dependencies=[pep.session_only("sign-out")])
    async def logout(
        request: Request,
        session: CurrentSession,
        _form: SessionForm,
    ) -> Response:
        app = demo(request)
        app.sessions.end(session)
        forget_session(request)
        event = app.events.build(
            EventType.LOGOUT, user_id=session.user_id, session_id=session.handle, ip=session.last_ip
        )
        await app.events.send(event)
        response = RedirectResponse("/login", status_code=303)
        clear_session_cookie(response, app.settings.cookie_secure)
        return response

    return router
