"""Both PEP modes enforce the same thing: every test here runs with the dependency and with the middleware."""

import warnings
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI, Request
from pep_app import DECISION_ID, FakeHooks, FakePdp, Probe, build
from starlette.responses import Response

from authz_pep import Cause, Deny, InvalidResource, Mode, Outcome, StepUp, Unauthenticated, Unavailable

Setup = tuple[FastAPI, FakePdp, FakeHooks, Probe]

with warnings.catch_warnings():
    warnings.simplefilter(
        "ignore"
    )  # Starlette 1.10 warns that its TestClient wants httpx2; only websockets use it
    from starlette.testclient import TestClient
    from starlette.websockets import WebSocketDisconnect

ALICE = {"X-User": "alice"}


@pytest.fixture
def static_dir(tmp_path: Path) -> Path:
    (tmp_path / "site.css").write_text("body { margin: 0 }")
    return tmp_path


@pytest.fixture(params=[Mode.DEPENDENCY, Mode.MIDDLEWARE], ids=["dependency", "middleware"])
def mode(request: pytest.FixtureRequest) -> Mode:
    return Mode(request.param)


@pytest.fixture
def setup(mode: Mode, static_dir: Path) -> Setup:
    app, _, pdp, hooks, probe = build(mode, static_dir)
    return app, pdp, hooks, probe


@pytest.fixture
def http(setup: Setup) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=setup[0]), base_url="http://demo.test")


async def test_allow_runs_the_endpoint_with_one_pdp_call(setup: Setup, http: httpx.AsyncClient) -> None:
    _, pdp, _, probe = setup
    response = await http.get("/documents/fin-042", headers=ALICE)
    assert response.status_code == 200
    assert response.json() == {"doc": "fin-042", "decision_id": str(DECISION_ID)}
    assert pdp.calls == [("alice", "read", "document", "fin-042")]
    assert probe.executed == ["read fin-042"]


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        (Deny(DECISION_ID, ("POLICY_DENY",)), 403),
        (StepUp(DECISION_ID, ("POLICY_REQUIRES_STEP_UP",), "mfa", 900), 401),
        (Unavailable(Cause.TIMEOUT), 503),
    ],
    ids=["deny", "step-up", "unavailable"],
)
async def test_a_refusal_never_reaches_the_endpoint(
    setup: Setup, http: httpx.AsyncClient, answer: Outcome, status: int
) -> None:
    _, pdp, hooks, probe = setup
    pdp.answers["fin-900"] = answer
    response = await http.post("/documents/fin-900/delete", headers=ALICE)
    assert response.status_code == status
    assert hooks.refusals == [answer]
    assert probe.executed == []


async def test_no_session_is_refused_without_asking_the_pdp(setup: Setup, http: httpx.AsyncClient) -> None:
    _, pdp, hooks, probe = setup
    assert (await http.get("/documents/fin-042")).status_code == 401
    assert (await http.get("/account/me")).status_code == 401
    assert pdp.calls == []
    assert hooks.refusals == [Unauthenticated(), Unauthenticated()]
    assert probe.executed == []


async def test_session_only_route_from_a_router_level_declaration(
    setup: Setup, http: httpx.AsyncClient
) -> None:
    _, pdp, _, probe = setup
    assert (await http.get("/account/me", headers=ALICE)).status_code == 200
    assert pdp.calls == []
    assert probe.executed == ["me"]


async def test_an_id_the_pdp_cannot_accept_is_refused_locally(setup: Setup, http: httpx.AsyncClient) -> None:
    _, pdp, hooks, _ = setup
    assert (await http.get("/documents/FIN-900", headers=ALICE)).status_code == 404
    assert pdp.calls == []
    assert hooks.refusals == [InvalidResource()]


@pytest.mark.parametrize(
    ("method", "path", "status"),
    [
        ("HEAD", "/documents/fin-900", 405),  # FastAPI 0.165 adds no implicit HEAD to GET routes
        ("OPTIONS", "/documents/fin-900", 405),  # no CORS middleware: a preflight gets nothing
        ("GET", "/documents/fin-900/", 307),  # slash redirect, then the canonical path is enforced
        ("GET", "/documents", 404),
        ("GET", "/admin", 404),
    ],
)
async def test_unmatched_methods_and_paths_run_no_endpoint(
    setup: Setup, http: httpx.AsyncClient, method: str, path: str, status: int
) -> None:
    _, pdp, _, probe = setup
    response = await http.request(method, path, headers=ALICE)
    assert response.status_code == status
    assert pdp.calls == []
    assert probe.executed == []


async def test_public_routes_and_the_public_mount_need_nothing(setup: Setup, http: httpx.AsyncClient) -> None:
    _, pdp, _, _ = setup
    assert (await http.get("/health")).status_code == 200
    assert (await http.get("/static/site.css")).text == "body { margin: 0 }"
    assert (await http.get("/static/../pep_app.py")).status_code == 404
    assert pdp.calls == []


async def test_a_route_added_after_startup_is_denied(setup: Setup, http: httpx.AsyncClient) -> None:
    app, pdp, _, probe = setup

    async def backdoor() -> dict[str, str]:
        probe.executed.append("backdoor")
        return {"secret": "x"}

    app.add_api_route("/backdoor", backdoor)
    response = await http.get("/backdoor", headers=ALICE)
    assert response.status_code == 403
    assert probe.executed == []
    assert pdp.calls == []


def test_websocket_allowed_and_denied(setup: Setup) -> None:
    app, pdp, _, probe = setup
    with TestClient(app) as client:
        with client.websocket_connect("/feed", headers=ALICE) as ws:
            assert ws.receive_text() == "hello"
        assert probe.executed == ["feed"]
        pdp.answers["ops-console-prod"] = Deny(DECISION_ID, ("POLICY_DENY",))
        with pytest.raises(WebSocketDisconnect) as closed, client.websocket_connect("/feed", headers=ALICE):
            pass
        assert closed.value.code == 1008
        with pytest.raises(WebSocketDisconnect), client.websocket_connect("/feed"):
            pass
    assert probe.executed == ["feed"]


async def test_the_same_guard_twice_is_one_declaration_and_one_pdp_call(static_dir: Path) -> None:
    from authz_pep import coverage_problems  # noqa: PLC0415

    app, pep, pdp, _, _ = build(Mode.DEPENDENCY, static_dir)
    guard = pep.protect("read", "expense", id_param="expense_id")

    @app.get("/expenses/{expense_id}", dependencies=[guard])
    async def read_expense(expense_id: str, _: None = guard) -> dict[str, str]:  # type: ignore[assignment]
        return {"expense": expense_id}

    assert coverage_problems(app, pep) == []
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as http:
        assert (await http.get("/expenses/exp-1001", headers=ALICE)).status_code == 200
    assert pdp.calls == [("alice", "read", "expense", "exp-1001")]  # per-request dependency cache


async def test_middleware_mode_without_the_middleware_fails_closed(static_dir: Path) -> None:
    """The second layer: a route in middleware mode checks that a decision was made for it."""
    app, _, pdp, hooks, probe = build(Mode.MIDDLEWARE, static_dir, install=False)
    from authz_pep import PepRefused  # noqa: PLC0415

    async def handler(_: Request, exc: Exception) -> Response:
        assert isinstance(exc, PepRefused)
        return exc.response

    app.add_exception_handler(PepRefused, handler)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as http:
        assert (await http.get("/documents/fin-042", headers=ALICE)).status_code == 503
        assert (await http.get("/account/me", headers=ALICE)).status_code == 503
        assert (await http.get("/health")).status_code == 200
    assert hooks.refusals == [Unavailable(Cause.NOT_ENFORCED)] * 2
    assert pdp.calls == []
    assert probe.executed == []
