"""What-if inputs (Module 7, C4): attribute overrides by catalog path, type-checked, and a risk override.

An override replaces what the PIP or an audit record supplied; ``None`` removes the attribute, so a policy
sees it as missing (UNKNOWN). Values arrive as JSON and are parsed with the catalog type, so a what-if can
never put into a bag a value the real pipeline could not produce.
"""

from collections.abc import Mapping
from datetime import datetime
from decimal import Decimal, InvalidOperation
from ipaddress import ip_address
from typing import Any

from authz_core.decision.combiner import RiskView
from authz_core.model.enums import RiskLevel
from authz_core.pip.attributes import Attributes, AttributeValue
from authz_core.policy.catalog import CATALOG, RESOURCE_ONLY, AttrType, Kind
from authz_core.risk.settings import LevelThresholds

IDENTITY_PATHS = frozenset({"action", "subject.id", "resource.type", "resource.id"})
"""Paths that say which request this is: change the request instead of overriding them."""


class OverrideError(ValueError):
    """An override the catalog does not allow; ``path`` names it (``risk`` for the risk override)."""

    def __init__(self, path: str, message: str) -> None:
        super().__init__(f"{path}: {message}")
        self.path = path


def parse_value(path: str, value: Any) -> AttributeValue | None:
    """One JSON value to the catalog type of ``path``; None stays None (missing)."""
    if path not in CATALOG:
        raise OverrideError(path, "not in the attribute catalog")
    if path in IDENTITY_PATHS:
        raise OverrideError(path, "identifies the request; change the request instead")
    if value is None:
        return None
    try:
        return _parse(CATALOG[path], value)
    except (ValueError, TypeError, InvalidOperation) as exc:
        raise OverrideError(path, str(exc) or type(exc).__name__) from exc


def _parse(attr_type: AttrType, value: Any) -> AttributeValue:
    match attr_type.kind:
        case Kind.BOOL if isinstance(value, bool):
            return value
        case Kind.INT if isinstance(value, int) and not isinstance(value, bool):
            return value
        case Kind.DECIMAL if isinstance(value, str) or (
            isinstance(value, int) and not isinstance(value, bool)
        ):
            number = Decimal(value)
            if not number.is_finite():
                raise ValueError("decimal must be finite")
            return number
        case Kind.DATETIME if isinstance(value, str):
            moment = datetime.fromisoformat(value)
            if moment.tzinfo is None:
                raise ValueError("time needs a zone offset")
            return moment
        case Kind.IP if isinstance(value, str):
            return ip_address(value)
        case Kind.STRING_SET if isinstance(value, list) and all(isinstance(v, str) for v in value):
            return frozenset(value)
        case Kind.ENUM if isinstance(value, str):
            if value not in attr_type.values:
                raise ValueError(f"must be one of {', '.join(attr_type.values)}")
            return value
        case Kind.STRING if isinstance(value, str):
            return value
    raise TypeError(f"expected {attr_type.kind.value}, got {type(value).__name__}")


def apply_overrides(
    attrs: Mapping[str, AttributeValue], overrides: Mapping[str, Any]
) -> tuple[Attributes, frozenset[str]]:
    """The bag with the overrides applied, and the overridden paths (marked ``override`` in a trace)."""
    values = dict(attrs)
    for path, raw in overrides.items():
        parsed = parse_value(path, raw)
        owners = RESOURCE_ONLY.get(path)
        if parsed is not None and owners is not None and values.get("resource.type") not in owners:
            # The PIP can never produce it (the Resource model refuses it): neither may a what-if (Module 8).
            exists_on = ", ".join(sorted(t.value for t in owners))
            raise OverrideError(path, f"exists only on {exists_on}, not on {values.get('resource.type')}")
        if parsed is None:
            values.pop(path, None)
        else:
            values[path] = parsed
    return Attributes(values), frozenset(overrides)


def risk_override(spec: Mapping[str, Any], thresholds: LevelThresholds) -> RiskView:
    """``{"level": "HIGH", "projected_level": "LOW"}``, ``{"score": 72, "projected_score": 20}`` or
    ``{"available": false}``. A score maps to its level through the configured thresholds; without a
    projection, step-up cannot rescue a DENY (decision-model.md step 6)."""
    allowed = {"level", "projected_level", "score", "projected_score", "available"}
    if unknown := set(spec) - allowed:
        raise OverrideError("risk", f"unknown fields {', '.join(sorted(unknown))}")
    if spec.get("available") is False:
        if set(spec) != {"available"}:
            raise OverrideError("risk", "available false takes no level or score")
        return RiskView.unavailable()
    if ("level" in spec) == ("score" in spec):
        raise OverrideError("risk", "give exactly one of level and score")
    if "level" in spec:
        if "projected_score" in spec:
            raise OverrideError("risk", "projected_score goes with score")
        return RiskView(
            _level(spec["level"]), _level(spec["projected_level"]) if "projected_level" in spec else None
        )
    if "projected_level" in spec:
        raise OverrideError("risk", "projected_level goes with level")
    projected = spec.get("projected_score")
    return RiskView(
        thresholds.level(_score(spec["score"])),
        thresholds.level(_score(projected)) if projected is not None else None,
    )


def _level(value: Any) -> RiskLevel:
    try:
        return RiskLevel(value)
    except ValueError as exc:
        raise OverrideError("risk", f"level must be one of {', '.join(RiskLevel)}") from exc


def _score(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 100:
        raise OverrideError("risk", "score must be an integer from 0 to 100")
    return value
