"""The step-up flow end to end against the fake PDP, in both PEP modes: success, failure, timeout,
abandonment, lockout, and the events the PDP receives."""

from typing import Any

import httpx
from demo_harness import Demo, decision, step_up


def mfa_unlocks(max_age: int = 900) -> Any:
    """A PDP that asks for a step-up until the request carries ``acr: mfa`` (decision-model step 8)."""

    def answer(body: dict[str, Any]) -> httpx.Response:
        if body["context"]["acr"] == "mfa":
            return decision("ALLOW", reasons=("POLICY_PERMIT", "STEP_UP_SATISFIED"))
        return step_up(max_age)

    return answer


def phone_code(demo: Demo, user: str) -> str:
    message = demo.app.state.demo.phones.latest(user)
    assert message is not None
    return str(message.code)


def wrong(code: str) -> str:
    return f"{(int(code) + 1) % 10**6:06d}"


async def start(demo: Demo, user: str, path: str) -> str:
    """Sign in, hit a page that needs a step-up, open the challenge; return its URL."""
    await demo.login(user)
    response = await demo.http.get(path)
    assert response.status_code == 303
    url = response.headers["location"]
    assert url.startswith("/step-up/")
    assert (await demo.http.get(url)).status_code == 200
    return url


async def test_success_retries_the_original_page_with_fresh_mfa(demo: Demo) -> None:
    demo.platform.answers["fin-900"] = mfa_unlocks()
    url = await start(demo, "bob", "/documents/fin-900")
    old_cookie = demo.http.cookies["demo_session"]
    demo.clock.advance(seconds=20)
    done = await demo.http.post(url, data={"code": phone_code(demo, "bob"), "csrf": demo.csrf()})
    assert done.status_code == 303
    assert done.headers["location"] == "/documents/fin-900"
    assert demo.platform.event_types() == ["LOGIN_SUCCESS", "STEP_UP_SUCCESS"]
    assert demo.http.cookies["demo_session"] != old_cookie  # rotated after the privilege change
    page = await demo.http.get("/documents/fin-900")
    assert page.status_code == 200
    assert "Acquisition plan" in page.text
    retry = demo.platform.authorize[-1]["context"]
    assert retry["acr"] == "mfa"
    assert retry["auth_time"] == demo.clock.now.isoformat()  # the MFA time, for the PDP's max_age check
    assert demo.app.state.demo.sessions.get(old_cookie) is None  # the pre-step-up cookie is dead


async def test_a_wrong_code_is_reported_and_the_right_one_still_works(demo: Demo) -> None:
    demo.platform.answers["fin-900"] = mfa_unlocks()
    url = await start(demo, "bob", "/documents/fin-900")
    code = phone_code(demo, "bob")
    bad = await demo.http.post(url, data={"code": wrong(code), "csrf": demo.csrf()})
    assert bad.status_code == 401
    assert "Wrong code" in bad.text
    assert (await demo.http.post(url, data={"code": code, "csrf": demo.csrf()})).status_code == 303
    assert demo.platform.event_types() == ["LOGIN_SUCCESS", "MFA_FAILURE", "STEP_UP_SUCCESS"]


async def test_three_wrong_answers_use_up_the_code(demo: Demo) -> None:
    demo.platform.answers["fin-900"] = mfa_unlocks()
    url = await start(demo, "bob", "/documents/fin-900")
    code = phone_code(demo, "bob")
    for _ in range(3):
        response = await demo.http.post(url, data={"code": wrong(code), "csrf": demo.csrf()})
    assert "used up" in response.text
    assert (await demo.http.post(url, data={"code": code, "csrf": demo.csrf()})).status_code == 401
    await demo.http.post(f"{url}/resend", data={"csrf": demo.csrf()})
    fresh = phone_code(demo, "bob")
    assert (await demo.http.post(url, data={"code": fresh, "csrf": demo.csrf()})).status_code == 303


async def test_a_code_older_than_120_seconds_is_refused_without_an_event(demo: Demo) -> None:
    demo.platform.answers["fin-900"] = mfa_unlocks()
    url = await start(demo, "bob", "/documents/fin-900")
    code = phone_code(demo, "bob")
    demo.clock.advance(seconds=121)
    late = await demo.http.post(url, data={"code": code, "csrf": demo.csrf()})
    assert late.status_code == 401
    assert "expired" in late.text
    assert demo.platform.event_types() == ["LOGIN_SUCCESS"]


async def test_an_abandoned_step_up_leaves_nothing_behind(demo: Demo) -> None:
    demo.platform.answers["fin-900"] = mfa_unlocks()
    url = await start(demo, "bob", "/documents/fin-900")
    code = phone_code(demo, "bob")
    demo.clock.advance(minutes=6)
    assert (await demo.http.post(url, data={"code": code, "csrf": demo.csrf()})).status_code == 404
    assert demo.app.state.demo.sessions.get(demo.http.cookies["demo_session"]).pending == {}
    again = await demo.http.get("/documents/fin-900")
    assert again.headers["location"].startswith("/step-up/")  # the PDP is simply asked again
    assert again.headers["location"] != url


async def test_five_failures_end_the_session(demo: Demo) -> None:
    demo.platform.answers["fin-900"] = mfa_unlocks()
    url = await start(demo, "bob", "/documents/fin-900")
    for _ in range(4):
        code = phone_code(demo, "bob")
        await demo.http.post(url, data={"code": wrong(code), "csrf": demo.csrf()})
        if _ == 2:
            await demo.http.post(f"{url}/resend", data={"csrf": demo.csrf()})
    csrf = demo.csrf()
    last = await demo.http.post(url, data={"code": wrong(phone_code(demo, "bob")), "csrf": csrf})
    assert last.headers["location"] == "/login?ended=1"
    assert demo.platform.event_types() == ["LOGIN_SUCCESS"] + ["MFA_FAILURE"] * 5 + ["LOGOUT"]
    assert (await demo.http.get("/")).status_code == 303


async def test_the_step_up_does_not_count_if_the_pdp_never_heard_of_it(demo: Demo) -> None:
    demo.platform.answers["fin-900"] = mfa_unlocks()
    url = await start(demo, "bob", "/documents/fin-900")
    demo.platform.event_status = 503
    response = await demo.http.post(url, data={"code": phone_code(demo, "bob"), "csrf": demo.csrf()})
    assert response.status_code == 503
    demo.platform.event_status = 202
    assert (await demo.http.get("/documents/fin-900")).status_code == 303  # still acr pwd: step-up again


async def test_a_payout_step_up_returns_to_the_confirmation_page(demo: Demo) -> None:
    demo.platform.answers["exp-1002"] = mfa_unlocks(300)
    await demo.login("bob")
    posted = await demo.http.post("/expenses/exp-1002/pay", data={"csrf": demo.csrf()})
    assert posted.status_code == 303
    url = posted.headers["location"]
    await demo.http.get(url)
    done = await demo.http.post(url, data={"code": phone_code(demo, "bob"), "csrf": demo.csrf()})
    assert done.headers["location"] == "/expenses/exp-1002/pay"  # confirm again; nothing replayed
    assert demo.app.state.demo.content.expenses["exp-1002"].status == "SUBMITTED"
    confirm = await demo.http.get("/expenses/exp-1002/pay")
    assert "Pay 7200.00 EUR to alice?" in confirm.text
    assert (await demo.http.post("/expenses/exp-1002/pay", data={"csrf": demo.csrf()})).status_code == 303
    assert demo.app.state.demo.content.expenses["exp-1002"].status == "PAID"


async def test_a_pending_step_up_belongs_to_one_session(demo: Demo) -> None:
    demo.platform.answers["fin-900"] = mfa_unlocks()
    url = await start(demo, "bob", "/documents/fin-900")
    await demo.http.post("/logout", data={"csrf": demo.csrf()})
    await demo.login("alice")
    assert (await demo.http.get(url)).status_code == 404


async def test_a_json_client_gets_an_rfc_9470_challenge(demo: Demo) -> None:
    demo.platform.answers["fin-900"] = step_up(900)
    await demo.login("bob")
    response = await demo.http.get("/documents/fin-900", headers={"Accept": "application/json"})
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == (
        'Bearer error="insufficient_user_authentication", acr_values="mfa", max_age=900'
    )
    assert response.json()["step_up_url"].startswith("/step-up/")


async def test_mfa_on_request_reports_mfa_success(demo: Demo) -> None:
    await demo.login("alice")
    started = await demo.http.post("/mfa", data={"csrf": demo.csrf()})
    url = started.headers["location"]
    await demo.http.get(url)
    done = await demo.http.post(url, data={"code": phone_code(demo, "alice"), "csrf": demo.csrf()})
    assert done.headers["location"] == "/"
    assert demo.platform.event_types() == ["LOGIN_SUCCESS", "MFA_SUCCESS"]
    await demo.http.get("/documents/fin-042")
    assert demo.platform.authorize[-1]["context"]["acr"] == "mfa"
