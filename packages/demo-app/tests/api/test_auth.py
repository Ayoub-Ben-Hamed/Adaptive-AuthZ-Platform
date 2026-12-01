"""Sign-in and sign-out through the app, in both PEP modes."""

import re

from demo_harness import ORIGIN, Demo


async def test_no_session_redirects_to_login_or_401_for_json(demo: Demo) -> None:
    assert (await demo.http.get("/")).headers["location"] == "/login"
    response = await demo.http.get("/", headers={"Accept": "application/json"})
    assert response.status_code == 401
    assert response.json()["code"] == "UNAUTHENTICATED"


async def test_login_records_the_session_and_keeps_the_cookie_secret(demo: Demo) -> None:
    response = await demo.login("alice")
    assert response.status_code == 303
    cookie = demo.http.cookies["demo_session"]
    (login,) = demo.platform.events
    assert login["type"] == "LOGIN_SUCCESS"
    assert login["user_id"] == "alice"
    assert login["ip"] == "198.51.100.10"
    assert re.fullmatch(r"s-[0-9a-f]{16}", login["session_id"])
    assert cookie not in str(demo.platform.events)  # the PDP and its audit never see the cookie value
    set_cookie = response.headers["set-cookie"].lower()
    assert "httponly" in set_cookie
    assert "samesite=lax" in set_cookie
    home = await demo.http.get("/")
    assert home.status_code == 200
    assert "Alice Martin" in home.text
    assert demo.platform.authorize == []  # the home page asks the PDP nothing


async def test_a_wrong_password_reports_a_failure_unknown_users_do_not(demo: Demo) -> None:
    assert (await demo.login("alice", "wrong-password")).status_code == 401
    assert (await demo.login("mallory", "wrong-password")).status_code == 401
    (failure,) = demo.platform.events
    assert failure["type"] == "LOGIN_FAILURE"
    assert failure["user_id"] == "alice"
    assert failure["session_id"].startswith("pre-")
    assert "demo_session" not in demo.http.cookies


async def test_login_fails_closed_when_the_event_api_is_down(demo: Demo) -> None:
    demo.platform.event_status = 503
    assert (await demo.login("alice")).status_code == 503
    assert "demo_session" not in demo.http.cookies
    assert len(demo.app.state.demo.sessions) == 0


async def test_login_needs_its_csrf_token_and_the_right_origin(demo: Demo) -> None:
    await demo.http.get("/login")
    form = {"username": "alice", "password": "demo-password-for-tests"}
    assert (await demo.http.post("/login", data=form)).status_code == 403
    token = demo.http.cookies["demo_login_csrf"]
    cross = await demo.http.post(
        "/login", data=form | {"csrf": token}, headers={"Origin": "http://evil.test"}
    )
    assert cross.status_code == 403
    same = await demo.http.post("/login", data=form | {"csrf": token}, headers={"Origin": ORIGIN})
    assert same.status_code == 303
    assert [e["type"] for e in demo.platform.events] == ["LOGIN_SUCCESS"]


async def test_logout_ends_the_session(demo: Demo) -> None:
    await demo.login("alice")
    old_cookie = demo.http.cookies["demo_session"]
    assert (await demo.http.post("/logout", data={"csrf": "wrong"})).status_code == 403
    assert (await demo.http.get("/")).status_code == 200  # a forged logout changes nothing
    response = await demo.http.post("/logout", data={"csrf": demo.csrf()})
    assert response.headers["location"] == "/login"
    assert demo.platform.event_types() == ["LOGIN_SUCCESS", "LOGOUT"]
    demo.http.cookies.set("demo_session", old_cookie)
    assert (await demo.http.get("/")).status_code == 303  # the old cookie is dead server-side


async def test_forwarded_headers_from_an_untrusted_peer_are_ignored(demo: Demo) -> None:
    demo.http.headers["X-Forwarded-For"] = "203.0.113.30"
    await demo.login("alice")
    assert demo.platform.events[0]["ip"] == "198.51.100.10"


async def test_documentation_endpoints_are_off_and_health_is_public(demo: Demo) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert (await demo.http.get(path)).status_code == 404
    assert (await demo.http.get("/health")).json() == {"status": "UP"}
    assert (await demo.http.get("/static/site.css")).status_code == 200
