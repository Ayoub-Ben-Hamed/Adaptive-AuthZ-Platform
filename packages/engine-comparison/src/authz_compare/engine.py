"""A typed wrapper around ``cedarpy`` (Cedar in process, plan D1), and a probe of the Cedar features the
installed wheel supports, so the translation relies on what runs, not on what a README says."""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import ModuleType
from typing import Any

cedarpy: ModuleType | None
try:
    import cedarpy
except ImportError:  # pragma: no cover (the harness tests skip instead)
    cedarpy = None

AVAILABLE = cedarpy is not None
"""False when the wheel cannot be imported: the differential tests skip with this reason."""

UNAVAILABLE_REASON = "cedarpy is not installed for this interpreter (uv sync installs it with authz-compare)"


@dataclass(frozen=True, slots=True)
class CedarAnswer:
    """Cedar's answer: allowed or not, the ``@id`` of each determining policy, and the policies that errored
    (Cedar skips them, docs: "skip on error")."""

    allowed: bool
    determining: tuple[str, ...]
    errors: tuple[str, ...]


class CedarEngine:
    """Policies and schema parsed once; one call per request."""

    def __init__(self, policies: str, schema: str | None = None) -> None:
        if cedarpy is None:
            raise RuntimeError(UNAVAILABLE_REASON)
        self._policies = cedarpy.PolicySet.from_str(policies)
        self._schema = cedarpy.Schema.from_str(schema) if schema is not None else None
        # Cedar names policies policy0, policy1, ... in text order; errors use those names.
        self._ids = _ID.findall(policies)

    def decide(self, request: Mapping[str, Any], entities: Sequence[Mapping[str, Any]]) -> CedarAnswer:
        """``is_authorized`` with the prebuilt policy set; the entities are passed as a list."""
        assert cedarpy is not None  # noqa: S101 (checked in __init__)
        result = cedarpy.is_authorized(
            dict(request), self._policies, [dict(e) for e in entities], self._schema
        )
        return answer(result, self._ids)

    def decide_batch(
        self, requests: Sequence[Mapping[str, Any]], entities: Sequence[Mapping[str, Any]]
    ) -> list[CedarAnswer]:
        """``is_authorized_batch``: one crossing into Rust for many requests over the same entities."""
        assert cedarpy is not None  # noqa: S101
        results = cedarpy.is_authorized_batch(
            [dict(r) for r in requests], self._policies, [dict(e) for e in entities], self._schema
        )
        return [answer(r, self._ids) for r in results]


_ID = re.compile(r'@id\("([^"]+)"\)')
_POSITION = re.compile(r"`policy(\d+)`")


def _named(cedar_id: str, ids: Sequence[str]) -> str:
    match = _POSITION.search(f"`{cedar_id}`")
    return ids[int(match.group(1))] if match and int(match.group(1)) < len(ids) else cedar_id


def answer(result: Any, ids: Sequence[str] = ()) -> CedarAnswer:
    """``AuthzResult`` to ``CedarAnswer``: determining and erroring policies named by their ``@id``."""
    reasons = [_named(r, ids) for r in result.diagnostics.reasons]
    errors = []
    for error in result.diagnostics.errors:
        match = _POSITION.search(str(error))
        errors.append(_named(f"policy{match.group(1)}", ids) if match else str(error))
    return CedarAnswer(bool(result.allowed), tuple(sorted(reasons)), tuple(sorted(errors)))


PROBES: dict[str, str] = {
    "has": "permit(principal, action, resource) when { context has flag && context.flag };",
    "like": 'permit(principal, action, resource) when { context.ticket like "INC-*" };',
    "decimal": (
        'permit(principal, action, resource) when { decimal("4000.00").lessThanOrEqual(decimal("5000.00")) };'
    ),
    "ip_isInRange": (
        'permit(principal, action, resource) when { ip("198.51.100.10").isInRange(ip("198.51.100.0/26")) };'
    ),
    "ip_isInRange_variadic": (
        "permit(principal, action, resource) when "
        '{ ip("198.51.100.130").isInRange(ip("198.51.100.0/26"), ip("198.51.100.128/26")) };'
    ),
    "datetime": (
        "permit(principal, action, resource) when "
        '{ datetime("2026-11-23T09:00:00Z").toTime() == duration("9h") };'
    ),
    "datetime_offset": (
        "permit(principal, action, resource) when "
        '{ datetime("2026-11-23T10:00:00+0100") == datetime("2026-11-23T09:00:00Z") };'
    ),
    "is_operator": "permit(principal is User, action, resource) when { true };",
    "entity_equality": "permit(principal, action, resource) when { resource.owner == principal };",
}
"""One minimal policy per feature the translation might use; ALLOW means the feature works."""


def probe() -> dict[str, bool]:
    """Which features the installed Cedar evaluates without error."""
    request = {
        "principal": 'User::"alice"',
        "action": 'Action::"read"',
        "resource": 'Document::"d1"',
        "context": {"flag": True, "ticket": "INC-1"},
    }
    entities: list[dict[str, Any]] = [
        {"uid": {"type": "User", "id": "alice"}, "attrs": {}, "parents": []},
        {
            "uid": {"type": "Document", "id": "d1"},
            "attrs": {"owner": {"__entity": {"type": "User", "id": "alice"}}},
            "parents": [],
        },
    ]
    out: dict[str, bool] = {}
    for name, policy in PROBES.items():
        try:
            out[name] = CedarEngine(f'@id("{name}")\n{policy}').decide(request, entities).allowed
        except Exception:  # noqa: BLE001 (a parse error means the feature is missing: that is the answer)
            out[name] = False
    return out
