"""Lab mode: simulated networks and devices for a loopback browser only, and the simulated phones."""

from demo_harness import Demo, running

from authz_demo.client_context import sign_device


async def choose(demo: Demo, network: str, device: str = "") -> None:
    await demo.http.get("/lab")
    token = demo.http.cookies["demo_lab_csrf"]  # double-submit: the form carries the cookie's value
    response = await demo.http.post("/lab", data={"network": network, "device": device, "csrf": token})
    assert response.status_code == 303


async def test_lab_routes_do_not_exist_without_lab_mode() -> None:
    async with running(peer="127.0.0.1") as demo:
        for path in ("/lab", "/lab/phone"):
            assert (await demo.http.get(path)).status_code == 404
        demo.http.cookies.set("demo_lab_network", "sao-paulo")
        await demo.login("alice")
        assert demo.platform.events[0]["ip"] == "127.0.0.1"  # the cookie means nothing here


async def test_a_loopback_browser_can_be_in_sao_paulo_on_an_unknown_device() -> None:
    async with running(peer="127.0.0.1", lab_mode=True) as demo:
        await choose(demo, "sao-paulo", "dev-evil")
        await demo.login("alice")
        login = demo.platform.events[0]
        assert (login["ip"], login["device_id"]) == ("203.0.113.30", "dev-evil")
        await demo.http.get("/documents/fin-042")
        context = demo.platform.authorize[-1]["context"]
        assert (context["ip"], context["device_id"]) == ("203.0.113.30", "dev-evil")
        assert demo.http.cookies["demo_device"] == sign_device(demo.app.state.demo.device_key, "dev-evil")


async def test_moving_networks_mid_session_sends_token_refresh_first() -> None:
    async with running(peer="127.0.0.1", lab_mode=True) as demo:
        await choose(demo, "office", "dev-alice-laptop")
        await demo.login("alice")
        await choose(demo, "hosting", "dev-alice-laptop")
        await demo.http.get("/documents/fin-042")
        assert demo.platform.event_types() == ["LOGIN_SUCCESS", "TOKEN_REFRESH"]
        assert demo.platform.events[1]["ip"] == "203.0.113.200"
        await demo.http.get("/documents/fin-042")
        assert demo.platform.event_types() == ["LOGIN_SUCCESS", "TOKEN_REFRESH"]  # once per change


async def test_lab_choices_are_ignored_for_a_remote_peer() -> None:
    async with running(peer="198.51.100.66", lab_mode=True) as demo:
        await choose(demo, "sao-paulo")
        await demo.login("alice")
        assert demo.platform.events[0]["ip"] == "198.51.100.66"


async def test_the_phone_page_shows_codes() -> None:
    async with running(peer="127.0.0.1", lab_mode=True) as demo:
        await demo.login("alice")
        started = await demo.http.post("/mfa", data={"csrf": demo.csrf()})
        await demo.http.get(started.headers["location"])
        code = demo.app.state.demo.phones.latest("alice").code
        assert code in (await demo.http.get("/lab/phone")).text
