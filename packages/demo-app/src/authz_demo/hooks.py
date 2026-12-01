"""The demo's side of the PEP: building the request context and turning refusals into HTTP."""

import secrets
from datetime import timedelta

import structlog
from starlette.requests import HTTPConnection, Request
from starlette.responses import RedirectResponse, Response

from authz_demo.events import EventType
from authz_demo.sessions import PendingStepUp, Session
from authz_demo.web import (
    clear_session_cookie,
    demo,
    forget_session,
    load_session,
    observed_device,
    observed_ip,
    page,
    problem,
    wants_json,
)
from authz_pep import (
    Deny,
    InvalidResource,
    PepContext,
    Protect,
    Refusal,
    SessionOnly,
    StepUp,
    Unauthenticated,
    Unavailable,
)

log = structlog.get_logger("authz_demo.pep")

PENDING_TTL = timedelta(minutes=5)
MAX_PENDING = 5
BREAK_GLASS_TTL = timedelta(minutes=5)


class DemoHooks:
    """Implements ``authz_pep.PepHooks`` for the demo app."""

    async def context(self, conn: HTTPConnection) -> PepContext | None:
        """Session facts plus what this request shows (IP, device). Sends ``TOKEN_REFRESH`` first when the
        session's IP changed, so the risk engine's R5 follows the network the request comes from."""
        session = load_session(conn)
        if session is None:
            return None
        ip = observed_ip(conn)
        if ip is None:
            log.warning("client_ip_unknown")
            return None
        device = observed_device(conn)
        if ip != session.last_ip:
            await self._token_refresh(conn, session, ip, device)
        app = demo(conn)
        glass = session.break_glass
        active = glass is not None and glass.until > app.clock()
        return PepContext(
            subject_id=session.user_id,
            session_id=session.handle,
            ip=ip,
            acr=session.acr,
            auth_time=session.auth_time,
            channel="web",
            device_id=device,
            break_glass=active,
            ticket_id=glass.ticket_id if active and glass else None,
        )

    async def _token_refresh(
        self, conn: HTTPConnection, session: Session, ip: str, device: str | None
    ) -> None:
        app = demo(conn)
        event = app.events.build(
            EventType.TOKEN_REFRESH,
            user_id=session.user_id,
            session_id=session.handle,
            ip=ip,
            device_id=device,
        )
        await app.events.send(event)  # awaited once; queued for a resend if the PDP is unreachable
        session.last_ip = ip

    async def refuse(self, conn: HTTPConnection, rule: Protect | SessionOnly, refusal: Refusal) -> Response:
        """One HTTP behavior per refusal; reason codes stay in logs, users see a decision id to quote."""
        # A websocket refusal ends in a close frame; only the side effects matter, so build no HTML.
        json = wants_json(conn) or conn.scope["type"] == "websocket"
        match refusal:
            case Unauthenticated():
                if json:
                    return problem(401, "UNAUTHENTICATED", "Sign in first")
                return RedirectResponse("/login", status_code=303)
            case StepUp():
                return self._step_up(conn, rule, refusal, json)
            case Deny(terminate_session=True):
                return await self._terminate(conn, refusal, json)
            case Deny():
                log.info("access_denied", decision_id=str(refusal.decision_id), reasons=list(refusal.reasons))
                hint = "STEP_UP_UNAVAILABLE" in refusal.reasons
                if json:
                    return problem(
                        403, "ACCESS_DENIED", "Access denied", decision_id=str(refusal.decision_id)
                    )
                return page(
                    as_request(conn), "denied.html", 403, decision_id=refusal.decision_id, mfa_hint=hint
                )
            case Unavailable():
                log.warning("authorization_unavailable", cause=refusal.cause, status=refusal.status)
                retry = str(min(refusal.retry_after or 5, 60))
                if json:
                    response: Response = problem(503, "AUTHORIZATION_UNAVAILABLE", "Try again shortly")
                else:
                    response = page(as_request(conn), "unavailable.html", 503)
                response.headers["Retry-After"] = retry
                return response
            case InvalidResource():
                return problem(404, "NOT_FOUND", "No such resource")

    def _step_up(
        self, conn: HTTPConnection, rule: Protect | SessionOnly, step: StepUp, json: bool
    ) -> Response:
        session = load_session(conn)
        if session is None:  # the PDP saw a session a moment ago; fail closed anyway
            return RedirectResponse("/login", status_code=303)
        app = demo(conn)
        now = app.clock()
        for stale in [p for p in session.pending.values() if now - p.created_at > PENDING_TTL]:
            del session.pending[stale.id]
        while len(session.pending) >= MAX_PENDING:
            del session.pending[next(iter(session.pending))]
        pending = PendingStepUp(
            id=secrets.token_urlsafe(16),
            acr=step.acr,
            max_age=step.max_age,
            return_path=return_path(conn, rule),
            created_at=now,
        )
        session.pending[pending.id] = pending
        url = f"/step-up/{pending.id}"
        log.info("step_up_required", decision_id=str(step.decision_id), max_age=step.max_age)
        if json:
            response = problem(401, "STEP_UP_REQUIRED", "Stronger authentication needed", step_up_url=url)
            response.headers["WWW-Authenticate"] = (
                'Bearer error="insufficient_user_authentication", '
                f'acr_values="{step.acr}", max_age={step.max_age}'
            )
            return response
        return RedirectResponse(url, status_code=303)

    async def _terminate(self, conn: HTTPConnection, deny: Deny, json: bool) -> Response:
        """TERMINATE_SESSION is an obligation: the PEP must end the session before answering."""
        app = demo(conn)
        session = load_session(conn)
        if session is not None:
            app.sessions.end(session)
            forget_session(conn)
            event = app.events.build(
                EventType.LOGOUT, user_id=session.user_id, session_id=session.handle, ip=session.last_ip
            )
            await app.events.send(event)
        log.warning("session_terminated", decision_id=str(deny.decision_id), reasons=list(deny.reasons))
        response: Response
        if json:
            response = problem(401, "SESSION_TERMINATED", "Session ended", decision_id=str(deny.decision_id))
        else:
            response = RedirectResponse("/login?ended=1", status_code=303)
        clear_session_cookie(response, app.settings.cookie_secure)
        return response


def as_request(conn: HTTPConnection) -> Request:
    """Templates need a ``Request``; in middleware mode the PEP hands over a bare ``HTTPConnection``.
    Rendering reads only the scope, never the body, so wrapping the scope is safe."""
    return conn if isinstance(conn, Request) else Request(conn.scope)


def return_path(conn: HTTPConnection, rule: Protect | SessionOnly) -> str:
    """Where to send the user after the step-up: the route's confirmation page, or the GET they asked for.
    Built from the matched route only, so it is always a local path (no open redirect)."""
    path = "/"
    if isinstance(rule, Protect) and rule.confirm is not None:
        path = rule.confirm.format(**conn.path_params)
    elif conn.scope["type"] == "http" and conn.scope["method"] == "GET":
        path = conn.url.path
    if not path.startswith("/") or path.startswith("//") or "\\" in path:
        return "/"
    return path
