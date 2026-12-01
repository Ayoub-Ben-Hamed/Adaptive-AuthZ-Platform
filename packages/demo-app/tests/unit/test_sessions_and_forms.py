"""Session store, password check, form parsing and the user directory."""

import json
from datetime import timedelta
from pathlib import Path

import pytest
from demo_harness import Clock
from starlette.requests import Request

from authz_demo.forms import FormError, check_origin, check_token, read_form
from authz_demo.sessions import SessionLimitError, SessionStore
from authz_demo.users import PasswordCheck, load_users

PDP_SEED = Path(__file__).resolve().parents[3] / "pdp-service" / "seed"


def store(clock: Clock, capacity: int = 10) -> SessionStore:
    return SessionStore(clock, timedelta(minutes=30), timedelta(hours=8), capacity)


def test_a_session_is_found_by_its_token_and_holds_only_the_digest() -> None:
    clock = Clock()
    sessions = store(clock)
    token, session = sessions.create("alice", "pwd", clock(), "198.51.100.10")
    assert sessions.get(token) is session
    assert session.handle.startswith("s-")
    assert token not in repr(sessions.__dict__)
    assert sessions.get("not-a-token") is None
    assert sessions.get(None) is None


def test_idle_and_absolute_limits() -> None:
    clock = Clock()
    sessions = store(clock)
    token, _ = sessions.create("alice", "pwd", clock(), "198.51.100.10")
    clock.advance(minutes=29)
    assert sessions.get(token) is not None
    clock.advance(minutes=31)
    assert sessions.get(token) is None
    token, _ = sessions.create("alice", "pwd", clock(), "198.51.100.10")
    for _ in range(17):  # active every 29 minutes, but past 8 hours in total
        clock.advance(minutes=29)
        sessions.get(token)
    assert sessions.get(token) is None


def test_rotation_keeps_the_session_and_kills_the_old_token() -> None:
    clock = Clock()
    sessions = store(clock)
    old, session = sessions.create("bob", "pwd", clock(), "198.51.100.10")
    csrf = session.csrf_token
    new = sessions.rotate(session)
    assert sessions.get(old) is None
    assert sessions.get(new) is session
    assert session.csrf_token != csrf


def test_end_and_capacity() -> None:
    clock = Clock()
    sessions = store(clock, capacity=2)
    token, session = sessions.create("alice", "pwd", clock(), "198.51.100.10")
    sessions.create("bob", "pwd", clock(), "198.51.100.10")
    with pytest.raises(SessionLimitError):
        sessions.create("carol", "pwd", clock(), "198.51.100.10")
    sessions.end(session)
    assert sessions.get(token) is None
    sessions.create("carol", "pwd", clock(), "198.51.100.10")
    clock.advance(hours=9)
    sessions.create("dave", "pwd", clock(), "198.51.100.10")  # expired ones are purged when full
    assert len(sessions) == 1


async def test_password_check() -> None:
    check = PasswordCheck("demo-password-for-tests")
    assert await check.verify("demo-password-for-tests")
    assert not await check.verify("demo-password-for-test")
    assert not await check.verify("")


def request(
    body: bytes, content_type: str = "application/x-www-form-urlencoded", origin: str | None = None
) -> Request:
    headers = [(b"content-type", content_type.encode())]
    if origin is not None:
        headers.append((b"origin", origin.encode()))
    sent = False

    async def receive() -> dict[str, object]:
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return Request({"type": "http", "method": "POST", "headers": headers, "path": "/"}, receive)


async def test_read_form() -> None:
    assert await read_form(request(b"a=1&b=&c=x%20y")) == {"a": "1", "b": "", "c": "x y"}


@pytest.mark.parametrize(
    ("req", "status"),
    [
        (request(b"a=1&a=2"), 400),
        (request(b"a=" + b"x" * 17_000), 413),
        (request(b'{"a": 1}', "application/json"), 415),
        (request(b"a=%ff"), 400),
        (request(b"&".join(b"f%d=1" % i for i in range(40))), 400),
    ],
    ids=["duplicate", "too-large", "json", "not-utf8", "too-many-fields"],
)
async def test_refused_forms(req: Request, status: int) -> None:
    with pytest.raises(FormError) as refused:
        await read_form(req)
    assert refused.value.status == status


def test_origin_and_token_checks() -> None:
    check_origin(request(b"", origin="http://127.0.0.1:8081"), "http://127.0.0.1:8081")
    check_origin(request(b""), "http://127.0.0.1:8081")  # no Origin: the token decides
    with pytest.raises(FormError):
        check_origin(request(b"", origin="http://evil.test"), "http://127.0.0.1:8081")
    check_token("abc", "abc")
    for expected, given in [("abc", "abd"), ("abc", None), (None, "abc"), ("", "")]:
        with pytest.raises(FormError):
            check_token(expected, given)


def test_the_user_directory_matches_the_pdp_seed() -> None:
    """The identity side and the PIP are separate systems; this is the sync check between them."""
    subjects = json.loads((PDP_SEED / "subjects.json").read_text(encoding="utf-8"))
    expected = {s["id"]: s["mfa_enrolled"] for s in subjects if s["employment_type"] != "SERVICE"}
    assert {u.id: u.mfa_enrolled for u in load_users().values()} == expected
