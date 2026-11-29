"""Every number of the risk engine in one place. Rationale per number: risk-engine-design.md section 2."""

from dataclasses import dataclass
from datetime import timedelta

from authz_core.model.enums import RiskLevel


@dataclass(frozen=True, slots=True)
class RiskSettings:
    """Rule parameters. ``bands`` are (minimum count, points), ascending."""

    r1_window: timedelta = timedelta(minutes=15)
    r1_bands: tuple[tuple[int, int], ...] = ((3, 25), (6, 40), (10, 60))
    r2_points: int = 20
    device_memory: timedelta = timedelta(days=90)
    r3_points: int = 40
    r3_min_km: float = 500.0
    r3_max_kmh: float = 1000.0
    r3_full_for: timedelta = timedelta(hours=2)
    r3_zero_at: timedelta = timedelta(hours=8)
    r4_points: int = 10
    r5_tor_or_bad: int = 30
    r5_hosting: int = 20
    r6_window: timedelta = timedelta(minutes=5)
    r6_bands: tuple[tuple[int, int], ...] = ((10, 20), (20, 40), (30, 60))
    r6_service_multiplier: int = 10
    max_score: int = 100


def band(count: int, bands: tuple[tuple[int, int], ...], multiplier: int = 1) -> int:
    """Points of the highest band whose minimum ``count`` reaches (0 below the first)."""
    points = 0
    for minimum, value in bands:
        if count >= minimum * multiplier:
            points = value
    return points


@dataclass(frozen=True, slots=True)
class LevelThresholds:
    """Lower bounds of MEDIUM, HIGH and CRITICAL. Settings ``AUTHZ_RISK_MEDIUM``, ``_HIGH``, ``_CRITICAL``."""

    medium: int = 30
    high: int = 60
    critical: int = 85

    def __post_init__(self) -> None:
        if not 0 < self.medium < self.high < self.critical <= 100:
            raise ValueError(
                "risk thresholds must be ascending within 1..100, "
                f"got {self.medium}, {self.high}, {self.critical}"
            )

    def level(self, score: int) -> RiskLevel:
        """The level of a score: LOW below ``medium``, CRITICAL from ``critical``."""
        if score >= self.critical:
            return RiskLevel.CRITICAL
        if score >= self.high:
            return RiskLevel.HIGH
        if score >= self.medium:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW
