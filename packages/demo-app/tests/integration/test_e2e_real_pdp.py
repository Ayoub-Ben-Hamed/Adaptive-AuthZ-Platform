"""End to end: the demo app over real TCP to the real PDP, with real Postgres, Redis, policies, risk rules
and clocks. Both PEP modes. The last test stops the PDP."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass

import httpx
import pytest
from demo_harness import ORIGIN, PASSWORD, settings
from e2e_pdp import PEP_KEY, PRODUCER_KEY, RealPdp
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from authz_demo.client_context import sign_device
from authz_demo.main import create_app
from authz_pep import Mode

pytestmark = pytest.mark.integration


@dataclass
class Browser:
    """One browser (own cookie jar) on the demo app."""

    http: httpx.AsyncClient
    app: object

    async def login(self, user: str) -> None:
        await self.http.get("/login")
        token = self.http.cookies["demo_login_csrf"]
        response = await self.http.post(
            "/login", data={"username": user, "password": PASSWORD, "csrf": token}
        )
        assert response.status_code == 303, response.text

    def csrf(self) -> str:
        session = self.app.state.demo.sessions.get(self.http.cookies["demo_session"])  # type: ignore[attr-defined]
        assert session is not None
        return str(session.csrf_token)

    def code(self, user: str) -> str:
        message = self.app.state.demo.phones.latest(user)  # type: ignore[attr-defined]
        assert message is not None
        return str(message.code)

    def handle(self) -> str:
        session = self.app.state.demo.sessions.get(self.http.cookies["demo_session"])  # type: ignore[attr-defined]
        return str(session.handle)

    async def step_up(self, user: str, location: str) -> httpx.Response:
        assert location.startswith("/step-up/"), location
        await self.http.get(location)
        return await self.http.post(location, data={"code": self.code(user), "csrf": self.csrf()})


@asynccontextmanager
async def demo_app(pdp: RealPdp, mode: Mode) -> AsyncIterator[object]:
    app = create_app(
        settings(
            mode,
            pdp_url=pdp.url,
            pep_api_key=PEP_KEY,
            event_producer_api_key=PRODUCER_KEY,
            lab_mode=True,
            pdp_timeout_ms=2500,
        )
    )  # real transports, real clock
    async with app.router.lifespan_context(app):
        yield app


@asynccontextmanager
async def browser(app: object, peer: str = "127.0.0.1", device: str | None = None) -> AsyncIterator[Browser]:
    transport = httpx.ASGITransport(app=app, client=(peer, 50000))  # type: ignore[arg-type]
    async with httpx.AsyncClient(transport=transport, base_url=ORIGIN) as http:
        if device is not None:
            http.cookies.set("demo_device", sign_device(app.state.demo.device_key, device))  # type: ignore[attr-defined]
        yield Browser(http, app)


async def event_rows(pdp: RealPdp, session: str) -> list[tuple[str, str]]:
    engine = create_async_engine(pdp.database_url)
    try:
        async with engine.connect() as conn:
            rows = await conn.execute(
                text("select type, status from auth_events where session_id = :s order by received_at"),
                {"s": session},
            )
            return [(r.type, r.status) for r in rows]
    finally:
        await engine.dispose()


@pytest.fixture(params=[Mode.DEPENDENCY, Mode.MIDDLEWARE], ids=["dependency", "middleware"])
def mode(request: pytest.FixtureRequest) -> Mode:
    return Mode(request.param)


async def test_s_5_01_allowed_reads_and_events_in_the_pdp(real_pdp: RealPdp, mode: Mode) -> None:
    async with demo_app(real_pdp, mode) as app, browser(app, device="dev-alice-laptop") as alice:
        await alice.login("alice")
        assert "Employee handbook" in (await alice.http.get("/documents/doc-handbook")).text
        assert "Q3 budget review" in (await alice.http.get("/documents/fin-042")).text
        denied = await alice.http.get("/documents/fin-900")  # clearance MEDIUM: no policy applies
        assert denied.status_code == 403
        assert await event_rows(real_pdp, alice.handle()) == [("LOGIN_SUCCESS", "applied")]


async def test_s_5_03_step_up_end_to_end(real_pdp: RealPdp, mode: Mode) -> None:
    async with demo_app(real_pdp, mode) as app, browser(app, device="dev-bob-laptop") as bob:
        await bob.login("bob")
        first = await bob.http.get("/documents/fin-900")
        assert first.status_code == 303  # P3: HIGH documents need a fresh MFA
        done = await bob.step_up("bob", first.headers["location"])
        assert done.headers["location"] == "/documents/fin-900"
        page = await bob.http.get("/documents/fin-900")
        assert page.status_code == 200
        assert "Acquisition plan" in page.text
        assert await event_rows(real_pdp, bob.handle()) == [
            ("LOGIN_SUCCESS", "applied"),
            ("STEP_UP_SUCCESS", "applied"),
        ]


async def test_s_5_07_payout_with_step_up_reported_once(real_pdp: RealPdp, mode: Mode) -> None:
    async with demo_app(real_pdp, mode) as app, browser(app, device="dev-bob-laptop") as bob:
        await bob.login("bob")
        confirm = await bob.http.get("/expenses/exp-1002/pay")  # 7,200 EUR: P6, MFA within 300 s
        assert confirm.status_code == 303
        done = await bob.step_up("bob", confirm.headers["location"])
        assert done.headers["location"] == "/expenses/exp-1002/pay"
        paid = await bob.http.post("/expenses/exp-1002/pay", data={"csrf": bob.csrf()})
        assert paid.status_code == 303
        assert app.state.demo.content.expenses["exp-1002"].status == "PAID"  # type: ignore[attr-defined]
        rows = await event_rows(real_pdp, bob.handle())
        assert rows[:2] == [("LOGIN_SUCCESS", "applied"), ("STEP_UP_SUCCESS", "applied")]
        # The completed payout: a history row under the decision id, applied once by the Lua marker.
        assert ("SENSITIVE_ACTION", "applied") in rows


async def test_s_5_12_sim_3_account_takeover_live(real_pdp: RealPdp, mode: Mode) -> None:
    """The victim works from the Paris office; an attacker with the password logs in from Sao Paulo on an
    unknown device, fails MFA three times, and is thrown out; the victim keeps working. Failures count
    per user for 15 minutes (R1) on this shared PDP, so each mode plays it with another victim."""
    victim = "alice" if mode is Mode.DEPENDENCY else "bob"
    async with (
        demo_app(real_pdp, mode) as app,
        browser(app, device=f"dev-{victim}-laptop") as user,
        browser(app, device="dev-evil") as attacker,
    ):
        user.http.cookies.set("demo_lab_network", "office")
        attacker.http.cookies.set("demo_lab_network", "sao-paulo")
        await user.login(victim)
        await attacker.login(victim)
        # R3 40 + R2 20 (+ R4 10 off hours): HIGH on a MEDIUM document, so a step-up.
        challenge = await attacker.http.get("/documents/fin-042")
        assert challenge.status_code == 303
        location = challenge.headers["location"]
        assert location.startswith("/step-up/")
        await attacker.http.get(location)
        real = attacker.code(victim)
        for _ in range(3):
            wrong = f"{(int(real) + 1) % 10**6:06d}"
            await attacker.http.post(location, data={"code": wrong, "csrf": attacker.csrf()})
        thrown_out = await attacker.http.get("/documents/fin-042")  # R1 25 more: 85 or more, CRITICAL
        assert thrown_out.headers["location"] == "/login?ended=1"
        assert (await attacker.http.get("/", follow_redirects=False)).status_code == 303
        # The victim's own session gets R1 25 (+ R4 10 off hours): still ALLOW on MEDIUM.
        assert (await user.http.get("/documents/fin-042")).status_code == 200


async def test_s_5_19_a_stopped_pdp_denies(real_pdp: RealPdp) -> None:
    """Last: stops the PDP for the rest of the module."""
    async with demo_app(real_pdp, Mode.DEPENDENCY) as app, browser(app, device="dev-alice-laptop") as alice:
        await alice.login("alice")
        assert (await alice.http.get("/documents/fin-042")).status_code == 200
        real_pdp.stop()
        response = await alice.http.get("/documents/fin-042")
        assert response.status_code == 503
        assert "Q3 budget review" not in response.text
