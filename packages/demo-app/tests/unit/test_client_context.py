"""Client IP and device cookie: what the app believes about the client, and what it ignores."""

from ipaddress import ip_network

import pytest

from authz_demo.client_context import client_ip, sign_device, verify_device

PROXY = (ip_network("10.0.0.0/8"),)


@pytest.mark.parametrize(
    ("peer", "forwarded", "trusted", "expected"),
    [
        pytest.param("198.51.100.10", "203.0.113.30", (), "198.51.100.10", id="no-proxies-header-ignored"),
        pytest.param(
            "198.51.100.10", "203.0.113.30", PROXY, "198.51.100.10", id="untrusted-peer-header-ignored"
        ),
        pytest.param("10.0.0.5", "203.0.113.30", PROXY, "203.0.113.30", id="trusted-peer"),
        pytest.param(
            "10.0.0.5", "192.0.2.66, 203.0.113.30", PROXY, "203.0.113.30", id="client-prefix-ignored"
        ),
        pytest.param("10.0.0.5", "203.0.113.30, 10.0.0.9", PROXY, "203.0.113.30", id="chain-of-proxies"),
        pytest.param("10.0.0.5", "10.0.0.7", PROXY, "10.0.0.5", id="only-proxies"),
        pytest.param("10.0.0.5", "203.0.113.30, garbage", PROXY, "10.0.0.5", id="garbage-from-proxy"),
        pytest.param("10.0.0.5", None, PROXY, "10.0.0.5", id="proxy-without-header"),
        pytest.param("2001:db8::1", "203.0.113.30", (), "2001:db8::1", id="ipv6-peer"),
        pytest.param("testclient", None, (), None, id="unparsable-peer"),
        pytest.param(None, "203.0.113.30", PROXY, None, id="no-peer"),
    ],
)
def test_client_ip(
    peer: str | None, forwarded: str | None, trusted: tuple[object, ...], expected: str | None
) -> None:
    assert client_ip(peer, forwarded, trusted) == expected  # type: ignore[arg-type]


KEY = b"device-key-for-tests-0123456789abcdef"


def test_a_signed_device_cookie_round_trips() -> None:
    assert verify_device(KEY, sign_device(KEY, "dev-alice-laptop")) == "dev-alice-laptop"


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "dev-alice-laptop",
        "dev-bob-laptop." + sign_device(KEY, "dev-alice-laptop").rpartition(".")[2],
        sign_device(b"another-key-another-key-another-key", "dev-alice-laptop"),
        "." + sign_device(KEY, "dev-alice-laptop").rpartition(".")[2],
    ],
    ids=["missing", "empty", "unsigned", "swapped-id", "other-key", "no-id"],
)
def test_forged_device_cookies_mean_no_device(value: str | None) -> None:
    assert verify_device(KEY, value) is None
