"""Validation of the authorization request: strictness, forged attributes, context rules."""

import copy
import json
from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from authz_core.model import AUTHORIZE_EXAMPLE, AuthorizationRequest, DomainValidationError


def body(**changes: Any) -> dict[str, Any]:
    """The example request with dotted-path overrides; a value of ``...`` deletes the key."""
    doc: dict[str, Any] = copy.deepcopy(AUTHORIZE_EXAMPLE)
    for path, value in changes.items():
        *parents, leaf = path.split("__")
        node = doc
        for key in parents:
            node = node[key]
        if value is ...:
            del node[leaf]
        else:
            node[leaf] = value
    return doc


def parse(doc: dict[str, Any]) -> AuthorizationRequest:
    return AuthorizationRequest.model_validate_json(json.dumps(doc))


def error_types(doc: dict[str, Any]) -> set[tuple[str, str]]:
    with pytest.raises(ValidationError) as info:
        parse(doc)
    return {(".".join(str(p) for p in e["loc"]), e["type"]) for e in info.value.errors()}


def test_example_is_valid() -> None:
    request = parse(body())
    assert request.subject.id == "alice"
    assert str(request.context.ip) == "198.51.100.10"


def test_device_id_is_optional() -> None:
    assert parse(body(context__device_id=...)).context.device_id is None


@pytest.mark.parametrize(
    ("field", "value", "expected"),
    [
        ("subject__department", "hr", ("subject.department", "extra_forbidden")),
        ("resource__sensitivity", "LOW", ("resource.sensitivity", "extra_forbidden")),
        ("context__time", "2026-11-23T12:00:00Z", ("context.time", "extra_forbidden")),
        ("risk", 0, ("risk", "extra_forbidden")),
    ],
)
def test_forged_attributes_are_rejected(field: str, value: object, expected: tuple[str, str]) -> None:
    assert expected in error_types(body(**{field: value}))


@pytest.mark.parametrize(
    ("field", "value", "expected_type"),
    [
        ("context__break_glass", "true", "bool_type"),
        ("context__break_glass", 1, "bool_type"),
        ("subject__id", 42, "string_type"),
        ("context__ip", "localhost", "value_error"),
        ("context__ip", 3325256714, "value_error"),
        ("context__auth_time", "2026-11-23T08:55:00", "timezone_aware"),
        ("action", "READ", "enum"),
        ("action", "browse", "enum"),
        ("resource__type", "Document", "enum"),
        ("subject__id", "Alice", "string_pattern_mismatch"),
        ("subject__id", "", "string_pattern_mismatch"),
        ("context__acr", "MFA", "enum"),
    ],
)
def test_no_coercion_and_closed_values(field: str, value: object, expected_type: str) -> None:
    types = {t for _, t in error_types(body(**{field: value}))}
    assert any(t.startswith(expected_type) for t in types), types


def test_missing_subject_is_reported_with_its_path() -> None:
    assert ("subject", "missing") in error_types(body(subject=...))


def test_break_glass_needs_a_ticket() -> None:
    types = error_types(body(context__break_glass=True))
    assert ("context", "value_error") in types


def test_ticket_format_is_left_to_policy() -> None:
    request = parse(body(context__break_glass=True, context__ticket_id="urgent"))
    assert request.context.ticket_id == "urgent"


def test_ipv6_is_accepted() -> None:
    assert parse(body(context__ip="2001:db8::7")).context.ip.version == 6


def test_auth_time_in_the_future_is_rejected_against_the_pdp_clock() -> None:
    request = parse(body(context__auth_time="2026-11-23T10:10:00Z"))
    request.check_clock(datetime(2026, 11, 23, 10, 9, 30, tzinfo=UTC))
    with pytest.raises(DomainValidationError) as info:
        request.check_clock(datetime(2026, 11, 23, 10, 0, tzinfo=UTC))
    assert info.value.path == "context.auth_time"


def test_models_are_immutable() -> None:
    request = parse(body())
    with pytest.raises(ValidationError):
        request.subject.id = "bob"  # type: ignore[misc]
