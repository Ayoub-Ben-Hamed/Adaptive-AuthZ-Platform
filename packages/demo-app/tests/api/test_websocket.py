"""The ops feed websocket: decided at the handshake and re-checked while open, in both PEP modes."""

import re
import warnings
from collections.abc import Iterator

import httpx
import pytest
from demo_harness import ORIGIN, PASSWORD, Clock, FakePlatform, decision, settings

from authz_demo.main import create_app
from authz_pep import Mode

with warnings.catch_warnings():
    warnings.simplefilter("ignore")  # Starlette 1.10 asks for httpx2 in its TestClient
    from starlette.testclient import TestClient, WebSocketTestSession
    from starlette.websockets import WebSocketDisconnect

FEED = "/ops/console/feed"
Browser = tuple[TestClient, FakePlatform]


@pytest.fixture(params=[Mode.DEPENDENCY, Mode.MIDDLEWARE], ids=["dependency", "middleware"])
def browser(request: pytest.FixtureRequest) -> Iterator[Browser]:
    """A signed-in erin in a synchronous test client (the only Starlette client that speaks websocket)."""
    platform = FakePlatform()
    app = create_app(
        settings(Mode(request.param)),
        pdp_transport=httpx.MockTransport(platform.route),
        event_transport=httpx.MockTransport(platform.route),
        clock=Clock(),
    )
    app.state.demo.feed_interval = 0.05
    with TestClient(app, base_url=ORIGIN, client=("198.51.100.10", 50000)) as client:
        token = re.search(r'name="csrf" value="([^"]+)"', client.get("/login").text)
        assert token is not None
        form = {"username": "erin", "password": PASSWORD, "csrf": token.group(1)}
        assert client.post("/login", data=form, follow_redirects=False).status_code == 303
        yield client, platform


def connect(client: TestClient, **headers: str) -> WebSocketTestSession:
    """Starlette's client opens websockets on ``testserver`` and drops cookies set for the base URL's
    host, so the session cookie goes in by hand."""
    cookie = {"cookie": f"demo_session={client.cookies['demo_session']}"}
    return client.websocket_connect(FEED, headers=cookie | headers)


def drain(ws: WebSocketTestSession) -> int:
    """Read until the server closes; return the close code."""
    try:
        while True:
            ws.receive_text()
    except WebSocketDisconnect as closed:
        return closed.code


def test_the_feed_opens_when_allowed(browser: Browser) -> None:
    client, platform = browser
    with connect(client) as ws:
        assert "payments-api OK" in ws.receive_text()
    assert platform.authorize[0]["resource"] == {"type": "ops_console", "id": "ops-console-prod"}


def test_the_handshake_is_refused_when_denied(browser: Browser) -> None:
    client, platform = browser
    platform.answers["ops-console-prod"] = decision("DENY", reasons=("NO_APPLICABLE_POLICY",))
    with pytest.raises(WebSocketDisconnect) as closed, connect(client):
        pass
    assert closed.value.code == 1008


def test_an_open_feed_is_closed_when_a_re_check_denies(browser: Browser) -> None:
    client, platform = browser
    with connect(client) as ws:
        ws.receive_text()
        platform.answers["ops-console-prod"] = decision(
            "DENY", {"type": "TERMINATE_SESSION"}, reasons=("RISK_CRITICAL",)
        )
        assert drain(ws) == 1008
    assert "LOGOUT" in platform.event_types()  # TERMINATE_SESSION was carried out
    assert client.get("/", follow_redirects=False).status_code == 303


def test_a_cross_site_websocket_is_refused(browser: Browser) -> None:
    client, platform = browser
    calls = len(platform.authorize)
    with (
        pytest.raises(WebSocketDisconnect),
        connect(client, Origin="http://evil.test"),
    ):
        pass
    assert len(platform.authorize) == calls
