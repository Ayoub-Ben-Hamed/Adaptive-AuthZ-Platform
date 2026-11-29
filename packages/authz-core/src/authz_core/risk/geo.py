"""Great-circle distance and travel speed for the impossible-travel rule."""

import math

EARTH_RADIUS_KM = 6371.0088
"""Mean Earth radius (IUGG). The Earth is not a sphere: haversine errs by up to about 0.5 %."""


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Distance in km between two points given in degrees.

    Pitfalls handled: trigonometric functions take radians, so degrees are converted first; rounding can
    push ``a`` slightly above 1 for antipodal points, so it is clamped before ``asin(sqrt(a))``. The
    haversine form stays accurate for short distances, where the ``acos`` law of cosines loses precision.
    """
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lambda = math.radians(lon2 - lon1)
    a = math.sin(d_phi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda / 2) ** 2
    a = min(1.0, max(0.0, a))
    return 2 * EARTH_RADIUS_KM * math.asin(math.sqrt(a))


def speed_kmh(distance_km: float, seconds: float) -> float:
    """Speed needed to cover the distance in the time; infinite for two logins at the same instant."""
    if seconds <= 0:
        return math.inf
    return distance_km / (seconds / 3600)
