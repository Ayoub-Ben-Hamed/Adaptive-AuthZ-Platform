"""The demo app against a fake platform (PDP and event API on httpx.MockTransport) with a settable clock."""

import asyncio
import json
import re
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from fastapi import FastAPI
from pydantic import SecretStr

from authz_demo.main import create_app
from authz_demo.settings import DemoSettings
from authz_pep import Mode

PASSWORD = "demo-password-for-tests"
ORIGIN = "http://127.0.0.1:8081"
START = datetime(2026, 11, 23, 9, 0, tzinfo=UTC)

Answer = Callable[[dict[str, Any]], httpx.Response]


def decision(
    effect: str = "ALLOW", *obligations: dict[str, Any], reasons: tuple[str, ...] = ()
) -> httpx.Response:
    """A PDP decision body."""
    return httpx.Response(
        200,
        json={
            "decision_id": str(uuid.uuid4()),
            "decision": effect,
            "reasons": list(reasons or ("POLICY_PERMIT",)),
            "obligations": list(obligations),
            "advice": [],
            "policy": {"result": "PERMIT", "matched": [], "release": 1},
            "ttl_seconds": 0,
        },
    )


def step_up(max_age: int = 900) -> httpx.Response:
    """A STEP_UP decision with its obligation."""
    return decision("STEP_UP", {"type": "STEP_UP", "acr": "mfa", "max_age": max_age})


@dataclass
class Clock:
    """Settable time for sessions, challenges and event timestamps."""

    now: datetime = START

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **delta: float) -> None:
        self.now += timedelta(**delta)


@dataclass
class FakePlatform:
    """Records authorization requests and events; answers are scripted per resource id."""

    answers: dict[str, Answer | httpx.Response] = field(default_factory=dict)
    authorize: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    event_status: int = 202
    default: httpx.Response | None = None
    pdp_delay: float = 0.0
    pdp_down: bool = False
    decision_ids: list[str] = field(default_factory=list)

    async def pdp(self, request: httpx.Request) -> httpx.Response:
        if self.pdp_down:
            raise httpx.ConnectError("connection refused", request=request)
        body = json.loads(request.content)
        self.authorize.append(body)
        if self.pdp_delay:
            await asyncio.sleep(self.pdp_delay)
        answer = self.answers.get(body["resource"]["id"], self.default or decision())
        response = answer(body) if callable(answer) else answer
        if response.headers.get("content-type") == "application/json":
            self.decision_ids.append(str(json.loads(response.content).get("decision_id")))
        return response

    async def event_api(self, request: httpx.Request) -> httpx.Response:
        if self.event_status >= 400:
            return httpx.Response(self.event_status, json={"code": "RISK_UNAVAILABLE"})
        self.events.append(json.loads(request.content))
        return httpx.Response(self.event_status, json={"status": "applied"})

    async def route(self, request: httpx.Request) -> httpx.Response:
        """One transport for both APIs, as on the real PDP."""
        if request.url.path == "/api/v1/events":
            return await self.event_api(request)
        return await self.pdp(request)

    def event_types(self) -> list[str]:
        return [e["type"] for e in self.events]


def settings(mode: Mode = Mode.DEPENDENCY, **overrides: Any) -> DemoSettings:
    """Explicit settings; never reads ``.env``."""
    values: dict[str, Any] = {
        "pdp_url": "http://pdp.test",
        "pep_api_key": SecretStr("pep-key-for-tests-0123456789"),
        "event_producer_api_key": SecretStr("producer-key-for-tests-0123"),
        "password": SecretStr(PASSWORD),
        "device_key": SecretStr("device-key-for-tests-0123456789abcdef"),
        "public_origin": ORIGIN,
        "cookie_secure": False,
        "pep_mode": mode,
        "log_level": "WARNING",
    } | overrides
    return DemoSettings(_env_file=None, **values)


@dataclass
class Demo:
    """A running demo app, its fake platform, its clock and a browser-like client."""

    app: FastAPI
    platform: FakePlatform
    clock: Clock
    http: httpx.AsyncClient

    async def login(self, user: str, password: str = PASSWORD) -> httpx.Response:
        """GET the form (login CSRF cookie), then POST it."""
        form = await self.http.get("/login")
        token = re.search(r'name="csrf" value="([^"]+)"', form.text)
        assert token is not None
        return await self.http.post(
            "/login", data={"username": user, "password": password, "csrf": token.group(1)}
        )

    def csrf(self) -> str:
        """The synchronizer token of the current session, as a form would carry it."""
        from authz_demo.web import Demo as Container  # noqa: PLC0415

        container: Container = self.app.state.demo
        token = self.http.cookies.get("demo_session")
        session = container.sessions.get(token)
        assert session is not None
        return session.csrf_token


@asynccontextmanager
async def running(
    mode: Mode = Mode.DEPENDENCY,
    *,
    peer: str = "198.51.100.10",
    **overrides: Any,
) -> AsyncIterator[Demo]:
    """Start the app (lifespan included, so the coverage check runs) with a fake platform."""
    platform, clock = FakePlatform(), Clock()
    app = create_app(
        settings(mode, **overrides),
        pdp_transport=httpx.MockTransport(platform.route),
        event_transport=httpx.MockTransport(platform.route),
        clock=clock,
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(peer, 50000)), base_url=ORIGIN
        ) as http,
    ):
        yield Demo(app, platform, clock, http)
