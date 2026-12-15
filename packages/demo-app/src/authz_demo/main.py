"""App factory: wires the PEP (in the configured mode), sessions, events and routes; checks route coverage
at startup."""

import asyncio
import contextlib
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from importlib.resources import files

import httpx
import structlog
from fastapi import FastAPI, Request
from starlette.responses import Response
from starlette.staticfiles import StaticFiles

from authz_demo.content import load_content
from authz_demo.events import EventEmitter
from authz_demo.forms import FormError
from authz_demo.hooks import DemoHooks
from authz_demo.logs import configure_logging
from authz_demo.origin_guard import OriginGuard
from authz_demo.routes import auth, documents, expenses, hr, lab, ops, pages, stepup
from authz_demo.sessions import SessionStore
from authz_demo.settings import DemoSettings
from authz_demo.users import PasswordCheck, load_users
from authz_demo.web import Demo, page, problem, wants_json
from authz_pep import ClientSettings, PdpClient, Pep, check_route_coverage

log = structlog.get_logger("authz_demo")


def utc_now() -> datetime:
    """The demo app's clock."""
    return datetime.now(UTC)


async def _form_error(request: Request, exc: Exception) -> Response:
    if not isinstance(exc, FormError):
        raise exc
    if wants_json(request):
        return problem(exc.status, "REQUEST_REFUSED", exc.message)
    return page(request, "error.html", exc.status, message=exc.message)


def create_app(
    settings: DemoSettings,
    *,
    pdp_transport: httpx.AsyncBaseTransport | None = None,
    event_transport: httpx.AsyncBaseTransport | None = None,
    clock: Callable[[], datetime] = utc_now,
) -> FastAPI:
    """Build the demo app. Tests pass fake transports and a clock; nothing reads ``.env`` here."""
    configure_logging(settings.log_level)
    deadline = settings.pdp_timeout_ms / 1000
    pdp = PdpClient(
        settings.pdp_url,
        settings.pep_api_key.get_secret_value(),
        ClientSettings(deadline=deadline, read=deadline),
        transport=pdp_transport,
    )
    events = EventEmitter(
        settings.pdp_url,
        settings.event_producer_api_key.get_secret_value(),
        clock,
        timeout=settings.event_timeout_ms / 1000,
        transport=event_transport,
    )
    pep = Pep(pdp, DemoHooks(), settings.pep_mode)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        check_route_coverage(app, pep)  # an undeclared route stops the app here
        resend = asyncio.create_task(events.run())
        log.info("demo_started", pep_mode=settings.pep_mode, lab_mode=settings.lab_mode)
        try:
            yield
        finally:
            resend.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await resend
            await events.flush()
            await events.aclose()
            await pdp.aclose()

    app = FastAPI(title="Veritas portal", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.demo = Demo(
        settings=settings,
        clock=clock,
        sessions=SessionStore(clock, settings.session_idle, settings.session_absolute),
        events=events,
        users=load_users(),
        passwords=PasswordCheck(settings.password.get_secret_value()),
        device_key=settings.device_key.get_secret_value().encode(),
        proxies=settings.proxy_networks(),
        content=load_content(),
    )
    app.state.pep = pep
    for module in (pages, auth, stepup, documents, expenses, hr, ops):
        app.include_router(module.build(pep))
    if settings.lab_mode:
        app.include_router(lab.build(pep))
    app.mount("/static", StaticFiles(directory=str(files("authz_demo").joinpath("static"))), name="static")
    pep.public_mount(
        "/static",
        "stylesheet and two scripts (page helpers, ops feed); nothing protected is ever placed there",
    )
    app.add_exception_handler(FormError, _form_error)
    pep.install(app)
    app.add_middleware(OriginGuard, public_origin=settings.public_origin)  # added last: outermost
    return app
