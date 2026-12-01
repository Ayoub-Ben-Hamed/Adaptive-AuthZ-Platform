"""The admin endpoint: the production ops console, its restart action, break-glass, and a live feed."""

import asyncio
import re
from datetime import timedelta

import structlog
from fastapi import APIRouter, BackgroundTasks, Request, WebSocket, WebSocketDisconnect
from starlette.responses import RedirectResponse, Response

from authz_demo.forms import FormError
from authz_demo.routes.auth import CurrentSession, SessionForm
from authz_demo.sessions import BreakGlass
from authz_demo.web import SCOPE_SESSION, demo, page, record_completed_action
from authz_pep import Enforced, Pep, Protect

log = structlog.get_logger("authz_demo.ops")

CONSOLE = "ops-console-prod"
TICKET = re.compile(r"^[A-Za-z0-9 _.-]{1,32}$")  # the PDP's TicketId; policy B1 checks the INC- format
BREAK_GLASS_TTL = timedelta(minutes=5)


def build(pep: Pep) -> APIRouter:
    """Console page, restart (admin), break-glass declaration, websocket feed."""
    router = APIRouter(prefix="/ops")
    restart_page = "/ops/console/restart"
    feed_guard = pep.protect("read", "ops_console", resource_id=CONSOLE)
    feed_rule = Pep.declaration_of(feed_guard)
    assert isinstance(feed_rule, Protect)  # noqa: S101 (narrowing)

    @router.get("/console", dependencies=[pep.protect("read", "ops_console", resource_id=CONSOLE)])
    async def console(request: Request) -> Response:
        return page(request, "ops.html", console=demo(request).content.ops_consoles[CONSOLE])

    @router.get("/console/restart", dependencies=[pep.protect("admin", "ops_console", resource_id=CONSOLE)])
    async def confirm_restart(request: Request) -> Response:
        target = demo(request).content.ops_consoles[CONSOLE]
        return page(
            request,
            "confirm.html",
            title=f"Restart {target.service} in production?",
            details=[("Console", CONSOLE), ("Restarts so far", str(target.restarts))],
            action="/ops/console/restart",
            button="Restart",
        )

    @router.post(
        "/console/restart",
        dependencies=[pep.protect("admin", "ops_console", resource_id=CONSOLE, confirm=restart_page)],
    )
    async def restart(
        request: Request, session: CurrentSession, _form: SessionForm, background: BackgroundTasks
    ) -> Response:
        target = demo(request).content.ops_consoles[CONSOLE]
        target.restarts += 1
        allow = Pep.current(request)
        if allow is not None:
            if "AUDIT_ALERT" in allow.advice:
                log.warning("audit_alert", decision_id=str(allow.decision_id), user=session.user_id)
            background.add_task(record_completed_action, request, session, allow.decision_id)
        return RedirectResponse("/ops/console", status_code=303)

    @router.get("/break-glass", dependencies=[pep.session_only("break-glass declaration form")])
    async def break_glass_form(request: Request) -> Response:
        return page(request, "break_glass.html")

    @router.post("/break-glass", dependencies=[pep.session_only("break-glass declaration")])
    async def declare_break_glass(request: Request, session: CurrentSession, form: SessionForm) -> Response:
        """Declaring is not granting: the PDP decides the next admin request with ``break_glass`` set."""
        ticket = form.get("ticket", "").strip()
        if not TICKET.fullmatch(ticket):
            raise FormError(400, "ticket: 1 to 32 letters, digits, spaces, dots, dashes or underscores")
        session.break_glass = BreakGlass(ticket, demo(request).clock() + BREAK_GLASS_TTL)
        log.warning("break_glass_declared", user=session.user_id, ticket=ticket)
        return RedirectResponse(restart_page, status_code=303)

    @router.websocket("/console/feed", dependencies=[feed_guard])
    async def feed(websocket: WebSocket) -> None:
        """Decided at the handshake, then again every ``feed_interval`` seconds: a long-lived connection
        must not outlive the decision that opened it (logout, risk rising to CRITICAL)."""
        app = demo(websocket)
        await websocket.accept()
        try:
            while True:
                target = app.content.ops_consoles[CONSOLE]
                await websocket.send_text(
                    f"{app.clock().isoformat()} {target.service} OK restarts={target.restarts}"
                )
                await asyncio.sleep(app.feed_interval)
                websocket.scope.pop(SCOPE_SESSION, None)  # re-read the session: it may have ended
                result = await pep.evaluate(websocket, feed_rule, {})
                if not isinstance(result, Enforced):
                    await pep.hooks.refuse(websocket, feed_rule, result)  # side effects only
                    await websocket.close(code=1008)
                    return
        except WebSocketDisconnect:
            return

    return router
