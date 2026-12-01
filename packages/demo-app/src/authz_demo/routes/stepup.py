"""The step-up flow: challenge page, code check, events, and the return to the original page.

Session-only routes: they must work while the PDP is asking for a step-up, so they cannot themselves
depend on a decision. They change only authentication facts (``acr``, ``auth_time``); the next protected
request is decided by the PDP again.
"""

import secrets

import structlog
from fastapi import APIRouter, Request
from starlette.responses import RedirectResponse, Response

from authz_demo.events import Delivery, EventType
from authz_demo.mfa import Verdict, check, issue, live_pending
from authz_demo.routes.auth import CurrentSession, SessionForm
from authz_demo.sessions import PendingStepUp, Session
from authz_demo.web import (
    clear_session_cookie,
    demo,
    end_session,
    observed_device,
    observed_ip,
    page,
    set_session_cookie,
)
from authz_pep import Pep

log = structlog.get_logger("authz_demo.stepup")


def _challenge_page(request: Request, pending: PendingStepUp, status: int = 200, **flags: object) -> Response:
    return page(request, "stepup.html", status, pending=pending, **flags)


def build(pep: Pep) -> APIRouter:
    """Step-up and login-time MFA."""
    router = APIRouter()
    during_step_up = "step-up challenge: reachable while the PDP asks for a step-up"

    @router.post("/mfa", dependencies=[pep.session_only("MFA on request, from the home page")])
    async def start_mfa(request: Request, session: CurrentSession, _form: SessionForm) -> Response:
        pending = PendingStepUp(
            id=secrets.token_urlsafe(16),
            acr="mfa",
            max_age=0,
            return_path="/",
            created_at=demo(request).clock(),
            purpose="login",
        )
        session.pending[pending.id] = pending
        return RedirectResponse(f"/step-up/{pending.id}", status_code=303)

    @router.get("/step-up/{pending_id}", dependencies=[pep.session_only(during_step_up)])
    async def challenge(request: Request, pending_id: str, session: CurrentSession) -> Response:
        app = demo(request)
        now = app.clock()
        pending = live_pending(session, pending_id, now)
        if pending is None:
            return page(request, "error.html", 404, message="This verification expired. Open the page again.")
        current = session.challenge
        if current is None or current.pending_id != pending.id:
            issue(session, pending, app.phones, now)
        return _challenge_page(request, pending)

    @router.post("/step-up/{pending_id}/resend", dependencies=[pep.session_only(during_step_up)])
    async def resend(
        request: Request, pending_id: str, session: CurrentSession, _form: SessionForm
    ) -> Response:
        app = demo(request)
        now = app.clock()
        pending = live_pending(session, pending_id, now)
        if pending is None:
            return page(request, "error.html", 404, message="This verification expired. Open the page again.")
        if not issue(session, pending, app.phones, now):
            return _challenge_page(request, pending, 429, too_many_codes=True)
        return RedirectResponse(f"/step-up/{pending.id}", status_code=303)

    @router.post("/step-up/{pending_id}", dependencies=[pep.session_only(during_step_up)])
    async def verify(
        request: Request, pending_id: str, session: CurrentSession, form: SessionForm
    ) -> Response:
        app = demo(request)
        now = app.clock()
        pending = live_pending(session, pending_id, now)
        if pending is None:
            return page(request, "error.html", 404, message="This verification expired. Open the page again.")
        verdict = check(session, pending, form.get("code", ""), now)
        match verdict:
            case Verdict.ACCEPTED:
                return await _accepted(request, session, pending)
            case Verdict.EXPIRED:
                return _challenge_page(
                    request, pending, 401, expired=True
                )  # no event: not evidence of attack
            case Verdict.WRONG | Verdict.CODE_SPENT | Verdict.LOCKED:
                await _failure_event(request, session)
                if verdict is Verdict.LOCKED:
                    log.warning("mfa_lockout", user=session.user_id, session=session.handle)
                    await end_session(request, session)
                    response = RedirectResponse("/login?ended=1", status_code=303)
                    clear_session_cookie(response, app.settings.cookie_secure)
                    return response
                return _challenge_page(request, pending, 401, wrong=True, spent=verdict is Verdict.CODE_SPENT)

    return router


async def _failure_event(request: Request, session: Session) -> None:
    app = demo(request)
    event = app.events.build(
        EventType.MFA_FAILURE,
        user_id=session.user_id,
        session_id=session.handle,
        ip=observed_ip(request) or session.last_ip,
        device_id=observed_device(request),
    )
    await app.events.send(event)


async def _accepted(request: Request, session: Session, pending: PendingStepUp) -> Response:
    """The PDP must learn about the MFA before the retry, or the retry meets the old risk."""
    app = demo(request)
    now = app.clock()
    kind = EventType.STEP_UP_SUCCESS if pending.purpose == "step_up" else EventType.MFA_SUCCESS
    event = app.events.build(
        kind,
        user_id=session.user_id,
        session_id=session.handle,
        ip=observed_ip(request) or session.last_ip,
        device_id=observed_device(request),
    )
    if await app.events.send_now(event) is not Delivery.DELIVERED:
        log.warning("step_up_not_recorded", user=session.user_id)
        return page(request, "unavailable.html", 503)
    session.acr = "mfa"
    session.auth_time = now
    session.mfa_failures = 0
    del session.pending[pending.id]
    token = app.sessions.rotate(session)  # privilege changed: new cookie, the old one stops working
    log.info("mfa_completed", user=session.user_id, purpose=pending.purpose)
    response = RedirectResponse(pending.return_path, status_code=303)
    set_session_cookie(response, token, app.settings.cookie_secure)
    return response
