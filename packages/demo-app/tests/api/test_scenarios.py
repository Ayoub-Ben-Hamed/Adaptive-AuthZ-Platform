"""Module 5 scenarios not covered elsewhere: PDP failures, termination, bypass classes, the startup
safeguard, one PDP call per request. Both PEP modes (the ``demo`` fixture)."""

import httpx
import pytest
from demo_harness import Demo, FakePlatform, decision, settings

from authz_demo.main import create_app
from authz_pep import RouteCoverageError

DOC = "/documents/fin-042"


@pytest.mark.parametrize(
    ("failure", "retry_after"),
    [
        pytest.param({"pdp_down": True}, "5", id="pdp-down"),
        pytest.param({"pdp_delay": 1.0}, "5", id="pdp-slower-than-300-ms"),
        pytest.param(
            {"default": httpx.Response(429, headers={"Retry-After": "12"})}, "12", id="rate-limited"
        ),
        pytest.param(
            {"default": httpx.Response(500, json={"code": "ENGINE_FAILURE"})}, "5", id="engine-failure"
        ),
        pytest.param(
            {"default": httpx.Response(401, json={"code": "UNAUTHENTICATED"})}, "5", id="pep-key-rejected"
        ),
        pytest.param({"default": httpx.Response(200, text="<html>proxy</html>")}, "5", id="not-a-decision"),
    ],
)
async def test_s_5_13_any_pdp_failure_is_503_and_never_the_page(
    demo: Demo, failure: dict[str, object], retry_after: str
) -> None:
    await demo.login("alice")
    for name, value in failure.items():
        setattr(demo.platform, name, value)
    response = await demo.http.get(DOC)
    assert response.status_code == 503
    assert response.headers["retry-after"] == retry_after
    assert "Q3 budget review" not in response.text


async def test_s_5_11_authentication_is_not_authorization(demo: Demo) -> None:
    """frank (TERMINATED) can sign in; G1 denies everything the PDP is asked."""
    demo.platform.default = decision("DENY", reasons=("GUARDRAIL_DENY",))
    assert (await demo.login("frank")).status_code == 303
    for path in (DOC, "/documents/doc-handbook", "/expenses/exp-1001", "/ops/console"):
        assert (await demo.http.get(path)).status_code == 403


async def test_terminate_session_on_a_page_ends_the_session(demo: Demo) -> None:
    await demo.login("alice")
    demo.platform.default = decision("DENY", {"type": "TERMINATE_SESSION"}, reasons=("RISK_CRITICAL",))
    response = await demo.http.get(DOC)
    assert response.headers["location"] == "/login?ended=1"
    assert demo.platform.event_types() == ["LOGIN_SUCCESS", "LOGOUT"]
    demo.platform.default = None
    assert (await demo.http.get(DOC)).status_code == 303  # no session left: back to login, PDP not asked
    assert len(demo.platform.authorize) == 1


async def test_s_5_18_one_pdp_call_per_request(demo: Demo) -> None:
    await demo.login("bob")
    await demo.http.get(DOC)
    await demo.http.post("/documents/fin-042/edit", data={"body": "x", "csrf": demo.csrf()})
    await demo.http.post("/expenses/exp-1003/pay", data={"csrf": demo.csrf()})
    assert [(r["action"], r["resource"]["id"]) for r in demo.platform.authorize] == [
        ("read", "fin-042"),
        ("update", "fin-042"),
        ("approve", "exp-1003"),
    ]


async def test_the_completed_action_event_carries_the_decision_id(demo: Demo) -> None:
    await demo.login("bob")
    await demo.http.post("/expenses/exp-1003/pay", data={"csrf": demo.csrf()})
    (event,) = [e for e in demo.platform.events if e["type"] == "SENSITIVE_ACTION"]
    assert event["event_id"] == demo.platform.decision_ids[-1]


@pytest.mark.parametrize(
    ("method", "path", "status"),
    [
        pytest.param("HEAD", DOC, 405, id="head"),
        pytest.param("OPTIONS", DOC, 405, id="preflight"),
        pytest.param("PUT", DOC, 405, id="other-method"),
        pytest.param("GET", DOC + "/", 307, id="trailing-slash"),
        pytest.param("GET", "/Documents/fin-042", 404, id="case"),
        pytest.param("GET", "/documents", 404, id="no-list-endpoint"),
        pytest.param("GET", "/docs", 404, id="swagger-ui"),
        pytest.param("GET", "/openapi.json", 404, id="openapi"),
        pytest.param("GET", "/static/../routes/auth.py", 404, id="static-traversal"),
        pytest.param("GET", "/static/%2e%2e/settings.py", 404, id="static-encoded-traversal"),
        pytest.param("GET", "/lab", 404, id="lab-off"),
    ],
)
async def test_s_5_14_bypass_classes_reach_no_endpoint(
    demo: Demo, method: str, path: str, status: int
) -> None:
    await demo.login("alice")
    response = await demo.http.request(method, path)
    assert response.status_code == status
    assert demo.platform.authorize == []
    assert "Q3 budget review" not in response.text


async def test_s_5_14_an_encoded_path_is_decided_for_what_the_router_sees(demo: Demo) -> None:
    await demo.login("alice")
    assert (await demo.http.get("/documents/fin%2D042")).status_code == 200
    assert demo.platform.authorize[0]["resource"]["id"] == "fin-042"


async def test_s_5_15_an_undeclared_route_stops_the_app() -> None:
    platform = FakePlatform()
    app = create_app(settings(), pdp_transport=httpx.MockTransport(platform.route))

    @app.get("/debug")
    async def debug() -> dict[str, str]:
        return {"secret": "x"}

    with pytest.raises(RouteCoverageError, match="/debug: 0 declarations"):
        async with app.router.lifespan_context(app):
            pass
