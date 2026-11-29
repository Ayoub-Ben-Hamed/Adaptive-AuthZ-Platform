"""Haversine distances and their pitfalls; the CIDR table (most specific match, unknown addresses)."""

import json
import math
from ipaddress import ip_address

import pytest
from pydantic import ValidationError

from authz_core.pip.ipintel import UNKNOWN_IP, CidrTable, IpRange, NetworkType, Reputation
from authz_core.risk.geo import EARTH_RADIUS_KM, haversine_km, speed_kmh

PARIS = (48.8566, 2.3522)
NEW_YORK = (40.7128, -74.0060)
TOKYO = (35.6762, 139.6503)
SAO_PAULO = (-23.5505, -46.6333)
BRUSSELS = (50.8503, 4.3517)


@pytest.mark.parametrize(
    ("a", "b", "km"),
    [
        (PARIS, NEW_YORK, 5837),
        (PARIS, TOKYO, 9712),
        (PARIS, SAO_PAULO, 9395),
        (PARIS, BRUSSELS, 264),
    ],
    ids=["paris-new-york", "paris-tokyo", "paris-sao-paulo", "paris-brussels"],
)
def test_known_distances(a: tuple[float, float], b: tuple[float, float], km: int) -> None:
    assert haversine_km(*a, *b) == pytest.approx(km, rel=0.005)
    assert haversine_km(*a, *b) == pytest.approx(haversine_km(*b, *a))


def test_same_point_and_antipodes() -> None:
    assert haversine_km(*PARIS, *PARIS) == 0
    # Antipodal points: rounding can make a = 1.0000000000000002; without the clamp asin() raises.
    assert haversine_km(0, 0, 0, 180) == pytest.approx(math.pi * EARTH_RADIUS_KM)
    assert haversine_km(45, 10, -45, -170) == pytest.approx(math.pi * EARTH_RADIUS_KM)


def test_short_distance_keeps_precision() -> None:
    # 0.00001 degree of latitude is about 1.11 m; the acos form returns 0 or noise at this scale.
    assert haversine_km(48.0, 2.0, 48.00001, 2.0) * 1000 == pytest.approx(1.112, rel=0.01)


def test_degrees_passed_as_radians_would_be_wrong() -> None:
    """The classic bug: feeding degrees to sin and cos. Paris to New York becomes a different number."""
    lat1, lon1, lat2, lon2 = *PARIS, *NEW_YORK
    a = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    wrong = 2 * EARTH_RADIUS_KM * math.asin(math.sqrt(min(1.0, a)))
    assert abs(wrong - haversine_km(lat1, lon1, lat2, lon2)) > 1000


def test_speed() -> None:
    assert speed_kmh(9712, 14 * 3600) == pytest.approx(693.7, rel=0.001)
    assert speed_kmh(100, 0) == math.inf


def row(cidr: str, network_type: str, **rest: object) -> IpRange:
    return IpRange.model_validate_json(
        json.dumps({"cidr": cidr, "network_type": network_type, "label": cidr} | rest)
    )


TABLE = CidrTable(
    [
        row("198.51.100.0/24", "CORPORATE", country="FR", lat=48.8566, lon=2.3522),
        row("198.51.100.66/32", "TOR", reputation="BAD"),
        row("2001:db8::/32", "RESIDENTIAL", country="DE", lat=52.52, lon=13.405),
    ]
)


def test_most_specific_range_wins() -> None:
    tor = TABLE.lookup(ip_address("198.51.100.66"))
    assert (tor.network_type, tor.reputation, tor.country) == (NetworkType.TOR, Reputation.BAD, None)
    office = TABLE.lookup(ip_address("198.51.100.65"))
    assert (office.network_type, office.country) == (NetworkType.CORPORATE, "FR")


def test_unknown_addresses_and_families() -> None:
    assert TABLE.lookup(ip_address("203.0.113.1")) is UNKNOWN_IP
    assert TABLE.lookup(ip_address("2001:db8::1")).country == "DE"
    assert TABLE.lookup(ip_address("::ffff:198.51.100.66")) is UNKNOWN_IP  # IPv4-mapped is not IPv4


def test_geo_reliable_network_types() -> None:
    reliable = {t for t in NetworkType if t.geo_reliable}
    assert reliable == {NetworkType.CORPORATE, NetworkType.RESIDENTIAL, NetworkType.MOBILE}


@pytest.mark.parametrize(
    "bad",
    [
        {"cidr": "10.0.0.1/8", "network_type": "CORPORATE", "label": "x"},
        {"cidr": "10.0.0.0/8", "network_type": "CORPORATE", "label": "x", "country": "FR"},
        {"cidr": "10.0.0.0/8", "network_type": "CLOUD", "label": "x"},
        {
            "cidr": "10.0.0.0/8",
            "network_type": "CORPORATE",
            "label": "x",
            "country": "FR",
            "lat": 91,
            "lon": 0,
        },
    ],
    ids=["host-bits", "partial-location", "unknown-type", "latitude-range"],
)
def test_invalid_rows(bad: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        IpRange.model_validate_json(json.dumps(bad))
