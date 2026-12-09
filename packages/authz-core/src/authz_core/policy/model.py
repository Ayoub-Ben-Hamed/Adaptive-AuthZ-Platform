"""The policy language: Pydantic models for policies, named conditions and condition trees.

A policy file is data, never code: it is parsed into these models (JSON mode, strict, unknown keys
rejected) and then compiled. Nothing here evaluates anything.
"""

import re
from enum import StrEnum
from ipaddress import ip_network
from typing import Annotated, Any, Literal, Self
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import Discriminator, Field, StringConstraints, Tag, field_validator, model_validator

from authz_core.model.base import Id, RequestModel
from authz_core.model.enums import Action, ResourceType
from authz_core.policy.patterns import PatternError, compile_pattern

MAX_DEPTH = 8
MAX_NODES = 64
MAX_LIST_VALUES = 256
MAX_PATTERN_LENGTH = 128
MAX_POLICIES_PER_RELEASE = 500

AttrPath = Annotated[str, StringConstraints(pattern=r"^(action|(subject|resource|env)\.[a-z][a-z_]{0,63})$")]
"""Attribute path such as ``subject.department``; the compiler checks it against the catalog."""

ListValue = Annotated[str, StringConstraints(min_length=1, max_length=256)]
Scalar = Annotated[str, StringConstraints(max_length=256)] | bool | int
"""Literal of a comparison. Decimals, times and enums are written as strings and typed by the compiler."""

HourMinute = Annotated[str, StringConstraints(pattern=r"^([01][0-9]|2[0-3]):[0-5][0-9]$")]

# A group that ends in a quantifier and is itself quantified, such as (a+)+ or (\d*){2,}: the classic
# catastrophic backtracking shape. A heuristic, not a proof (overlapping alternations are not caught).
_NESTED_QUANTIFIER = re.compile(r"\((?:[^()\\]|\\.)*[+*}]\)(?:[+*]|\{\d*,)")


class Tier(StrEnum):
    """Policy tier; each tier has its own combining algorithm (ADR-011)."""

    GUARDRAIL = "GUARDRAIL"
    STANDARD = "STANDARD"
    BREAK_GLASS = "BREAK_GLASS"


class PolicyEffect(StrEnum):
    """What a policy declares when its condition holds. ``step_up`` is permit plus a STEP_UP obligation."""

    PERMIT = "permit"
    DENY = "deny"
    STEP_UP = "step_up"


class Weekday(StrEnum):
    """Local day of the week in a time window."""

    MON = "MON"
    TUE = "TUE"
    WED = "WED"
    THU = "THU"
    FRI = "FRI"
    SAT = "SAT"
    SUN = "SUN"


class _Leaf(RequestModel):
    attr: AttrPath

    def _reject_explicit_null(self) -> None:
        if "value" in self.model_fields_set and getattr(self, "value", 0) is None:
            raise ValueError("value must not be null; a missing attribute is handled as UNKNOWN")


class _ValueOrRef(_Leaf):
    def _one_of_value_or_ref(self, value: object, attr_ref: str | None) -> None:
        self._reject_explicit_null()
        if (value is None) == (attr_ref is None):
            raise ValueError("exactly one of value or attr_ref is required")
        if attr_ref == self.attr:
            raise ValueError("attr_ref must name a different attribute")


class Compare(_ValueOrRef):
    """``attr op value`` or ``attr op attr_ref`` for equality and order."""

    op: Literal["eq", "neq", "gt", "gte", "lt", "lte"]
    value: Scalar | None = None
    attr_ref: AttrPath | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        self._one_of_value_or_ref(self.value, self.attr_ref)
        return self


class _ListLeaf(_Leaf):
    value: list[ListValue] = Field(min_length=1, max_length=MAX_LIST_VALUES)

    @field_validator("value")
    @classmethod
    def _unique(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("values must be unique")
        return value


class InList(_ListLeaf):
    """Membership of a scalar in a literal list."""

    op: Literal["in", "not_in"]


class Contains(_ValueOrRef):
    """A set attribute contains one element (a literal or another attribute)."""

    op: Literal["contains"]
    value: ListValue | None = None
    attr_ref: AttrPath | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        self._one_of_value_or_ref(self.value, self.attr_ref)
        return self


class ContainsSet(_ListLeaf):
    """A set attribute contains any or all of a literal list."""

    op: Literal["contains_any", "contains_all"]


class Matches(_Leaf):
    """A string attribute fully matches a regular expression."""

    op: Literal["matches"]
    value: Annotated[str, StringConstraints(min_length=1, max_length=MAX_PATTERN_LENGTH)]

    @field_validator("value")
    @classmethod
    def _safe_pattern(cls, value: str) -> str:
        if _NESTED_QUANTIFIER.search(value):
            raise ValueError("nested quantifiers are not allowed (catastrophic backtracking)")
        try:
            compile_pattern(value)
        except PatternError as exc:
            raise ValueError(f"invalid regular expression: {exc}") from None
        return value


class InCidr(_Leaf):
    """An IP attribute is inside one of the networks."""

    op: Literal["in_cidr"]
    value: list[ListValue] = Field(min_length=1, max_length=MAX_LIST_VALUES)

    @field_validator("value")
    @classmethod
    def _networks(cls, value: list[str]) -> list[str]:
        for network in value:
            try:
                ip_network(network, strict=True)
            except ValueError as exc:
                raise ValueError(f"{network!r} is not a network: {exc}") from None
        return value


class Exists(_Leaf):
    """The attribute is present in the bag. Never UNKNOWN."""

    op: Literal["exists"]


class TimeWindow(RequestModel):
    """Local days and a ``[start, end)`` interval; ``start > end`` wraps past midnight."""

    days: list[Weekday] = Field(min_length=1, max_length=7)
    start: HourMinute
    end: HourMinute
    tz: str | None = None
    tz_attr: AttrPath | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        if len(set(self.days)) != len(self.days):
            raise ValueError("days must be unique")
        if self.start == self.end:
            raise ValueError("start and end must differ")
        if (self.tz is None) == (self.tz_attr is None):
            raise ValueError("exactly one of tz or tz_attr is required")
        if self.tz is not None:
            try:
                ZoneInfo(self.tz)
            except ZoneInfoNotFoundError, ValueError:
                raise ValueError(f"unknown time zone {self.tz!r}") from None
        return self


class InTimeWindow(_Leaf):
    """A datetime attribute falls inside a local time window."""

    op: Literal["in_time_window"]
    window: TimeWindow


_LEAF_GROUPS = {
    "eq": "compare",
    "neq": "compare",
    "gt": "compare",
    "gte": "compare",
    "lt": "compare",
    "lte": "compare",
    "in": "in",
    "not_in": "in",
    "contains": "contains",
    "contains_any": "contains_set",
    "contains_all": "contains_set",
    "matches": "matches",
    "in_cidr": "in_cidr",
    "exists": "exists",
    "in_time_window": "in_time_window",
}
_COMPOSITE_KEYS = ("all", "any", "not", "ref")


def _node_tag(value: Any) -> str | None:
    """Pick the union member from the node's shape, so an error names one variant, not all of them."""
    if isinstance(value, dict):
        keys = [k for k in _COMPOSITE_KEYS if k in value]
        if len(keys) == 1:
            return keys[0]
        if not keys and isinstance(value.get("op"), str):
            return _LEAF_GROUPS.get(value["op"])
        return None
    for cls, tag in _MODEL_TAGS.items():
        if isinstance(value, cls):
            return tag
    return None


class All(RequestModel):
    """Kleene AND of its children."""

    all: list[Node] = Field(min_length=1, max_length=MAX_NODES)


class AnyOf(RequestModel):
    """Kleene OR of its children."""

    any: list[Node] = Field(min_length=1, max_length=MAX_NODES)


class Not(RequestModel):
    """Kleene NOT: TRUE and FALSE swap, UNKNOWN stays UNKNOWN."""

    not_: Node = Field(alias="not")


class Ref(RequestModel):
    """Reference to a named condition of the release, inlined by the compiler."""

    ref: Id


_MODEL_TAGS: dict[type, str] = {
    All: "all",
    AnyOf: "any",
    Not: "not",
    Ref: "ref",
    Compare: "compare",
    InList: "in",
    Contains: "contains",
    ContainsSet: "contains_set",
    Matches: "matches",
    InCidr: "in_cidr",
    Exists: "exists",
    InTimeWindow: "in_time_window",
}

type Leaf = Compare | InList | Contains | ContainsSet | Matches | InCidr | Exists | InTimeWindow

Node = Annotated[
    Annotated[All, Tag("all")]
    | Annotated[AnyOf, Tag("any")]
    | Annotated[Not, Tag("not")]
    | Annotated[Ref, Tag("ref")]
    | Annotated[Compare, Tag("compare")]
    | Annotated[InList, Tag("in")]
    | Annotated[Contains, Tag("contains")]
    | Annotated[ContainsSet, Tag("contains_set")]
    | Annotated[Matches, Tag("matches")]
    | Annotated[InCidr, Tag("in_cidr")]
    | Annotated[Exists, Tag("exists")]
    | Annotated[InTimeWindow, Tag("in_time_window")],
    Discriminator(
        _node_tag,
        custom_error_type="invalid_condition_node",
        custom_error_message="expected one of all, any, not, ref, or a leaf with a known op",
    ),
]
"""A condition node. Composite nodes are chosen by key, leaves by ``op``."""

for _model in (All, AnyOf, Not, Ref):
    _model.model_rebuild()


def children(node: Node) -> list[Node]:
    """Direct child nodes of a composite node; empty for leaves and references."""
    match node:
        case All(all=items) | AnyOf(any=items):
            return items
        case Not(not_=child):
            return [child]
        case _:
            return []


def tree_size(node: Node) -> tuple[int, int]:
    """Depth and node count of a tree, used for the limits."""
    kids = children(node)
    if not kids:
        return 1, 1
    sizes = [tree_size(k) for k in kids]
    return 1 + max(d for d, _ in sizes), 1 + sum(n for _, n in sizes)


def check_limits(node: Node) -> None:
    """Raise ``ValueError`` if the tree is deeper or larger than the language allows."""
    depth, count = tree_size(node)
    if depth > MAX_DEPTH:
        raise ValueError(f"condition depth {depth} exceeds {MAX_DEPTH}")
    if count > MAX_NODES:
        raise ValueError(f"condition has {count} nodes, more than {MAX_NODES}")


Wildcard = Literal["*"]


class Target(RequestModel):
    """Cheap pre-filter: the resource types and actions a policy applies to. ``["*"]`` means all."""

    resource_types: list[ResourceType | Wildcard] = Field(min_length=1, max_length=16)
    actions: list[Action | Wildcard] = Field(min_length=1, max_length=16)

    @field_validator("resource_types", "actions")
    @classmethod
    def _wildcard_alone(cls, value: list[Any]) -> list[Any]:
        if "*" in value and len(value) > 1:
            raise ValueError('"*" must be the only entry')
        if len(set(value)) != len(value):
            raise ValueError("entries must be unique")
        return value


Description = Annotated[str, StringConstraints(min_length=1, max_length=500)]


class Policy(RequestModel):
    """An authored policy. ``version`` is assigned by the store and is not part of the body."""

    id: Id
    description: Description
    tier: Tier
    target: Target
    condition: Node | None = None
    effect: PolicyEffect
    step_up_max_age: int | None = Field(default=None, ge=60, le=86_400)
    priority: int = Field(default=100, ge=0, le=1000)
    enabled: bool = True
    advice: list[Literal["AUDIT_ALERT"]] = Field(default_factory=list, max_length=1)

    @model_validator(mode="after")
    def _cross_field_rules(self) -> Self:
        if self.effect is PolicyEffect.STEP_UP and self.step_up_max_age is None:
            raise ValueError("effect step_up requires step_up_max_age")
        if self.effect is not PolicyEffect.STEP_UP and self.step_up_max_age is not None:
            raise ValueError("step_up_max_age is only allowed with effect step_up")
        if self.tier is Tier.GUARDRAIL and self.effect is not PolicyEffect.DENY:
            raise ValueError("GUARDRAIL policies can only deny")
        if self.tier is Tier.BREAK_GLASS and self.effect is PolicyEffect.DENY:
            raise ValueError("BREAK_GLASS policies can only permit or step_up")
        if self.advice and self.effect is PolicyEffect.DENY:
            raise ValueError("advice is only attached to permitting policies")
        if self.condition is not None:
            check_limits(self.condition)
        return self


class NamedCondition(RequestModel):
    """A reusable condition referenced from policies with ``{"ref": "<id>"}``."""

    id: Id
    description: Description
    condition: Node

    @model_validator(mode="after")
    def _limits(self) -> Self:
        check_limits(self.condition)
        return self


def policy_json_schema() -> dict[str, Any]:
    """JSON Schema of the policy language, exported to ``docs/api/policy.schema.json``."""
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Adaptive authorization policy language",
        "oneOf": [{"$ref": "#/$defs/Policy"}, {"$ref": "#/$defs/NamedCondition"}],
        "$defs": _merged_defs(),
    }


def _merged_defs() -> dict[str, Any]:
    defs: dict[str, Any] = {}
    for model in (Policy, NamedCondition):
        schema = model.model_json_schema(ref_template="#/$defs/{model}")
        defs |= schema.pop("$defs", {})
        defs[model.__name__] = schema
    return defs


def references(node: Node) -> set[str]:
    """Names of the named conditions a tree references directly (not through other conditions)."""
    if isinstance(node, Ref):
        return {node.ref}
    found: set[str] = set()
    for child in children(node):
        found |= references(child)
    return found
