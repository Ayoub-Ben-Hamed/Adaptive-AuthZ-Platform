"""The shipped IP table loads and answers the rows of risk-engine-design.md section 6."""

from ipaddress import ip_address
from pathlib import Path

import pytest

from authz_core.pip.ipintel import NetworkType, Reputation
from authz_pdp.adapters.ipintel import load_ip_table

TABLE = load_ip_table(Path(__file__).resolve().parents[2] / "seed" / "ip-intel.json")


@pytest.mark.parametrize(
    ("ip", "network_type", "reputation", "country"),
    [
        ("198.51.100.10", NetworkType.CORPORATE, Reputation.OK, "FR"),
        ("198.51.100.130", NetworkType.CORPORATE_VPN, Reputation.OK, "US"),
        ("198.51.100.66", NetworkType.TOR, Reputation.BAD, None),
        ("203.0.113.10", NetworkType.RESIDENTIAL, Reputation.OK, "FR"),
        ("203.0.113.30", NetworkType.RESIDENTIAL, Reputation.OK, "BR"),
        ("203.0.113.66", NetworkType.RESIDENTIAL, Reputation.BAD, "NG"),
        ("203.0.113.203", NetworkType.HOSTING, Reputation.OK, "DE"),
        ("192.0.2.77", NetworkType.MOBILE, Reputation.OK, "FR"),
        ("10.20.1.5", NetworkType.CORPORATE, Reputation.OK, "FR"),
        ("203.0.113.99", NetworkType.UNKNOWN, Reputation.OK, None),
    ],
)
def test_rows(ip: str, network_type: NetworkType, reputation: Reputation, country: str | None) -> None:
    info = TABLE.lookup(ip_address(ip))
    assert (info.network_type, info.reputation, info.country) == (network_type, reputation, country)
