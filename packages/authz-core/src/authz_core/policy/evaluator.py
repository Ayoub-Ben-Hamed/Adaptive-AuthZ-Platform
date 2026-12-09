"""Evaluate compiled conditions with Kleene logic, and one policy into an ``Outcome``.

Pure and synchronous: the only inputs are the compiled policy and the attribute bag (time is ``env.time``).
"""

from collections.abc import Mapping
from datetime import datetime, time
from decimal import Decimal
from ipaddress import IPv4Address, IPv6Address
from typing import cast
from zoneinfo import ZoneInfo

from authz_core.pip.attributes import AttributeValue
from authz_core.policy.catalog import AttrType, Kind
from authz_core.policy.compiled import (
    CAll,
    CAny,
    CCidr,
    CCompare,
    CContains,
    CContainsSet,
    CExists,
    CIn,
    CMatches,
    CNode,
    CNot,
    CompiledPolicy,
    CWindow,
)
from authz_core.policy.model import PolicyEffect
from authz_core.policy.trace import LeafTrace, Outcome, PolicyTrace, Truth, show

MAX_MATCH_LENGTH = 256

T, F, U = Truth.TRUE, Truth.FALSE, Truth.UNKNOWN


class AttributeTypeError(TypeError):
    """A bag value does not have its catalog type. An error (INDETERMINATE), never UNKNOWN."""


def truth(value: bool) -> Truth:
    """Two-valued to three-valued."""
    return T if value else F


def kleene_and(values: list[Truth]) -> Truth:
    """FALSE dominates, then UNKNOWN."""
    if F in values:
        return F
    return U if U in values else T


def kleene_or(values: list[Truth]) -> Truth:
    """TRUE dominates, then UNKNOWN."""
    if T in values:
        return T
    return U if U in values else F


def kleene_not(value: Truth) -> Truth:
    """NOT UNKNOWN is UNKNOWN."""
    return {T: F, F: T, U: U}[value]


_PY_TYPES: dict[Kind, type | tuple[type, ...]] = {
    Kind.STRING: str,
    Kind.INT: int,
    Kind.BOOL: bool,
    Kind.DECIMAL: Decimal,
    Kind.DATETIME: datetime,
    Kind.IP: (IPv4Address, IPv6Address),
    Kind.STRING_SET: frozenset,
    Kind.ENUM: str,
}


def checked(attrs: Mapping[str, AttributeValue], path: str, attr_type: AttrType) -> AttributeValue | None:
    """The value at ``path`` if present and of the catalog type; None if missing; raise if mistyped."""
    if path not in attrs:
        return None
    value = attrs[path]
    # bool is an int: "INT" must exclude it, "BOOL" must not accept 1.
    if isinstance(value, bool) != (attr_type.kind is Kind.BOOL) or not isinstance(
        value, _PY_TYPES[attr_type.kind]
    ):
        raise AttributeTypeError(f"{path} is {type(value).__name__}, catalog type {attr_type.kind.value}")
    if attr_type.kind is Kind.ENUM and value not in attr_type.values:
        raise AttributeTypeError(f"{path} value {value!r} is not a {attr_type.enum_name}")
    if isinstance(value, datetime) and value.tzinfo is None:
        raise AttributeTypeError(f"{path} is a naive datetime")
    return value


_STRING = AttrType(Kind.STRING)
_STRING_SET = AttrType(Kind.STRING_SET)
_IP = AttrType(Kind.IP)
_DATETIME = AttrType(Kind.DATETIME)


def describe(node: CNode) -> str:
    """Readable expression of a leaf for the trace, for example ``resource.amount lte 5000.00``."""
    match node:
        case CCompare(attr=a, op=op, value=v, ref=r):
            return f"{a} {op} {r}" if r is not None else f"{a} {op} {show(v)}"
        case CIn(attr=a, values=vs, negate=neg):
            return f"{a} {'not_in' if neg else 'in'} [{', '.join(sorted(vs))}]"
        case CContains(attr=a, value=v, ref=r):
            return f"{a} contains {r if r is not None else v}"
        case CContainsSet(attr=a, values=vs, mode=m):
            return f"{a} contains_{m} [{', '.join(sorted(vs))}]"
        case CMatches(attr=a, pattern=p):
            return f"{a} matches {p.pattern}"
        case CCidr(attr=a, networks=ns):
            return f"{a} in_cidr [{', '.join(str(n) for n in ns)}]"
        case CExists(attr=a):
            return f"{a} exists"
        case CWindow(attr=a, days=d, start=s, end=e, tz=tz, tz_attr=ta):
            zone = ta if ta is not None else str(tz)
            return f"{a} in_time_window days={sorted(d)} {s:%H:%M}-{e:%H:%M} {zone}"
        case _:
            return type(node).__name__


def evaluate_condition(node: CNode, attrs: Mapping[str, AttributeValue], leaves: list[LeafTrace]) -> Truth:
    """Kleene evaluation. Every child is evaluated (no short-circuit), so the trace is complete and the
    result cannot depend on child order."""
    match node:
        case CAll(children=kids):
            return kleene_and([evaluate_condition(k, attrs, leaves) for k in kids])
        case CAny(children=kids):
            return kleene_or([evaluate_condition(k, attrs, leaves) for k in kids])
        case CNot(child=child):
            return kleene_not(evaluate_condition(child, attrs, leaves))
        case _:
            seen: dict[str, str] = {}
            result = _leaf(node, attrs, seen)
            leaves.append(LeafTrace(describe(node), seen, result))
            return result


def _read(
    attrs: Mapping[str, AttributeValue], path: str, attr_type: AttrType, seen: dict[str, str]
) -> AttributeValue | None:
    value = checked(attrs, path, attr_type)
    seen[path] = show(value)
    return value


def _leaf(node: CNode, attrs: Mapping[str, AttributeValue], seen: dict[str, str]) -> Truth:
    match node:
        case CCompare():
            return _compare(node, attrs, seen)
        case CIn(attr=a, attr_type=t, values=vs, negate=neg):
            value = _read(attrs, a, t, seen)
            return U if value is None else truth((value in vs) != neg)
        case CContains() | CContainsSet():
            return _contains(node, attrs, seen)
        case CMatches(attr=a, pattern=p):
            text = _read(attrs, a, _STRING, seen)
            if text is None:
                return U
            text = cast(str, text)
            if len(text) > MAX_MATCH_LENGTH:
                raise AttributeTypeError(f"{a} is longer than {MAX_MATCH_LENGTH} characters")
            return truth(p.fullmatch(text) is not None)
        case CCidr(attr=a, networks=ns):
            ip = _read(attrs, a, _IP, seen)
            if ip is None:
                return U
            address = cast(IPv4Address | IPv6Address, ip)
            # An IPv4 address is never inside an IPv6 network (and the reverse): compare families first.
            return truth(any(address.version == n.version and address in n for n in ns))
        case CExists(attr=a):
            present = a in attrs
            seen[a] = show(attrs[a]) if present else show(None)
            return truth(present)
        case CWindow():
            return _window(node, attrs, seen)
    raise TypeError(f"not a leaf: {type(node).__name__}")  # pragma: no cover


def _contains(
    node: CContains | CContainsSet, attrs: Mapping[str, AttributeValue], seen: dict[str, str]
) -> Truth:
    items = _read(attrs, node.attr, _STRING_SET, seen)
    if isinstance(node, CContains):
        element = node.value if node.ref is None else _read(attrs, node.ref, _STRING, seen)
        if items is None or element is None:
            return U
        return truth(element in cast(frozenset[str], items))
    if items is None:
        return U
    members = cast(frozenset[str], items)  # checked() guarantees the type
    return truth(bool(node.values & members) if node.mode == "any" else node.values <= members)


def _compare(node: CCompare, attrs: Mapping[str, AttributeValue], seen: dict[str, str]) -> Truth:
    left = _read(attrs, node.attr, node.attr_type, seen)
    right = node.value if node.ref is None else _read(attrs, node.ref, node.attr_type, seen)
    if left is None or right is None:
        return U  # neq on a missing attribute is UNKNOWN, not TRUE
    if node.op == "eq":
        return truth(left == right)
    if node.op == "neq":
        return truth(left != right)
    a: object = left
    b: object = right
    if node.attr_type.kind is Kind.ENUM:
        # Ordered enums compare by rank: as strings "HIGH" < "LOW", which would invert clearance checks.
        a, b = node.attr_type.rank(cast(str, left)), node.attr_type.rank(cast(str, right))
    x, y = cast(int, a), cast(int, b)  # int, Decimal or datetime; the compiler checked both sides
    match node.op:
        case "gt":
            return truth(x > y)
        case "gte":
            return truth(x >= y)
        case "lt":
            return truth(x < y)
        case _:
            return truth(x <= y)


def _window(node: CWindow, attrs: Mapping[str, AttributeValue], seen: dict[str, str]) -> Truth:
    moment = _read(attrs, node.attr, _DATETIME, seen)
    zone = node.tz
    if node.tz_attr is not None:
        name = _read(attrs, node.tz_attr, _STRING, seen)
        zone = None if name is None else ZoneInfo(cast(str, name))
    if moment is None or zone is None:
        return U
    local = cast(datetime, moment).astimezone(zone)
    return truth(in_window(local.weekday(), local.time(), node.days, node.start, node.end))


def in_window(day: int, at: time, days: frozenset[int], start: time, end: time) -> bool:
    """``[start, end)`` on a listed day. A window with ``start > end`` belongs to the day it starts:
    FRI 22:00 to 06:00 includes Saturday 05:00 but not Friday 05:00."""
    if start < end:
        return day in days and start <= at < end
    return (day in days and at >= start) or ((day - 1) % 7 in days and at < end)


def evaluate_policy(policy: CompiledPolicy, attrs: Mapping[str, AttributeValue]) -> PolicyTrace:
    """One policy: condition truth to outcome. An exception makes only this policy INDETERMINATE."""
    permits = policy.effect is not PolicyEffect.DENY
    indeterminate = Outcome.INDETERMINATE_P if permits else Outcome.INDETERMINATE_D
    leaves: list[LeafTrace] = []
    try:
        result = T if policy.condition is None else evaluate_condition(policy.condition, attrs, leaves)
    except Exception as exc:  # noqa: BLE001 (isolation: a broken policy is INDETERMINATE, never a crash)
        return PolicyTrace(policy.ref, policy.tier, indeterminate, None, tuple(leaves), type(exc).__name__)
    if result is T:
        outcome = Outcome.PERMIT if permits else Outcome.DENY
    elif result is F or permits:
        outcome = Outcome.NOT_APPLICABLE  # missing data never grants
    else:
        outcome = Outcome.INDETERMINATE_D  # a deny we cannot rule out
    return PolicyTrace(policy.ref, policy.tier, outcome, result, tuple(leaves))
