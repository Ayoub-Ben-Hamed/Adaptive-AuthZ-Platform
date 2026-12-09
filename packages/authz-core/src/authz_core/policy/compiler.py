"""Compile validated policies into a ``CompiledRelease``: type checks, reference resolution, safety checks.

Every error is collected with a path, so an admin sees all problems of a release at once.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, time
from decimal import Decimal, InvalidOperation
from ipaddress import ip_address, ip_network
from zoneinfo import ZoneInfo

from authz_core.model.enums import Action, ResourceType
from authz_core.pip.attributes import AttributeValue
from authz_core.policy.catalog import CATALOG, RESOURCE_ONLY, AttrType, Kind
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
    CompiledRelease,
    CWindow,
    TargetKey,
)
from authz_core.policy.model import (
    MAX_DEPTH,
    MAX_NODES,
    MAX_POLICIES_PER_RELEASE,
    All,
    AnyOf,
    Compare,
    Contains,
    ContainsSet,
    Exists,
    InCidr,
    InList,
    InTimeWindow,
    Matches,
    NamedCondition,
    Node,
    Not,
    Policy,
    Ref,
    Tier,
    Weekday,
)
from authz_core.policy.patterns import compile_pattern

_ORDER_OPS = {"gt", "gte", "lt", "lte"}
_ORDERED_KINDS = {Kind.INT, Kind.DECIMAL, Kind.DATETIME}
_WEEKDAYS = list(Weekday)


@dataclass(frozen=True, slots=True)
class CompileIssue:
    """One compile error: a dotted path and a message."""

    path: str
    message: str


class CompileError(Exception):
    """The release does not compile; ``issues`` lists every error found."""

    def __init__(self, issues: Sequence[CompileIssue]) -> None:
        super().__init__("; ".join(f"{i.path}: {i.message}" for i in issues))
        self.issues = tuple(issues)


@dataclass(frozen=True, slots=True)
class VersionedPolicy:
    """A policy body with the version the store assigned to it."""

    policy: Policy
    version: int


class _AbortError(Exception):
    """Stops compiling one subtree after its error was recorded."""


class _PolicyCompiler:
    """Compiles the condition tree of one policy or named condition."""

    def __init__(
        self,
        conditions: Mapping[str, NamedCondition],
        catalog: Mapping[str, AttrType],
        issues: list[CompileIssue],
        permits: bool | None,
        resource_types: frozenset[ResourceType] | None = None,
    ) -> None:
        self._conditions = conditions
        self._catalog = catalog
        self._issues = issues
        self._permits = permits
        self._resource_types = resource_types

    def compile(self, node: Node, path: str, refs: tuple[str, ...] = ()) -> CNode | None:
        try:
            compiled = self._node(node, path, negated=False, refs=refs)
        except _AbortError:
            return None
        depth, count = _size(compiled)
        if depth > MAX_DEPTH:
            self._fail(path, f"depth {depth} after inlining named conditions exceeds {MAX_DEPTH}")
            return None
        if count > MAX_NODES:
            self._fail(path, f"{count} nodes after inlining named conditions, more than {MAX_NODES}")
            return None
        return compiled

    def _fail(self, path: str, message: str) -> None:
        self._issues.append(CompileIssue(path, message))

    def _abort(self, path: str, message: str) -> _AbortError:
        self._fail(path, message)
        return _AbortError()

    def _node(self, node: Node, path: str, *, negated: bool, refs: tuple[str, ...]) -> CNode:
        match node:
            case All(all=items):
                return CAll(self._many(items, f"{path}.all", negated, refs))
            case AnyOf(any=items):
                return CAny(self._many(items, f"{path}.any", negated, refs))
            case Not(not_=child):
                return CNot(self._node(child, f"{path}.not", negated=not negated, refs=refs))
            case Ref(ref=name):
                return self._ref(name, path, negated, refs)
            case _:
                return self._leaf(node, path, negated)

    def _many(self, items: list[Node], path: str, negated: bool, refs: tuple[str, ...]) -> tuple[CNode, ...]:
        out: list[CNode] = []
        failed = False
        for i, item in enumerate(items):
            try:
                out.append(self._node(item, f"{path}.{i}", negated=negated, refs=refs))
            except _AbortError:
                failed = True  # keep going to report errors of the siblings too
        if failed:
            raise _AbortError
        return tuple(out)

    def _ref(self, name: str, path: str, negated: bool, refs: tuple[str, ...]) -> CNode:
        if name in refs:
            cycle = " -> ".join((*refs[refs.index(name) :], name))
            raise self._abort(f"{path}.ref", f"reference cycle {cycle}")
        named = self._conditions.get(name)
        if named is None:
            raise self._abort(f"{path}.ref", f"unknown named condition {name!r}")
        return self._node(
            named.condition, f"conditions.{name}.condition", negated=negated, refs=(*refs, name)
        )

    def _attr(self, attr: str, path: str) -> AttrType:
        attr_type = self._catalog.get(attr)
        if attr_type is None:
            raise self._abort(path, f"unknown attribute {attr!r}")
        owners = RESOURCE_ONLY.get(attr)
        if owners is not None and self._resource_types is not None and not owners & self._resource_types:
            exists_on = ", ".join(sorted(t.value for t in owners))
            targets = ", ".join(sorted(t.value for t in self._resource_types))
            raise self._abort(path, f"{attr!r} exists only on {exists_on}; this policy targets {targets}")
        return attr_type

    def _leaf(self, node: Node, path: str, negated: bool) -> CNode:
        attr = node.attr  # type: ignore[union-attr]
        attr_type = self._attr(attr, f"{path}.attr")
        match node:
            case Compare():
                return self._compare(node, attr_type, path)
            case InList(op=op, value=values):
                self._need(attr_type, {Kind.STRING, Kind.ENUM}, op, path)
                for i, v in enumerate(values):
                    self._enum_member(attr_type, v, f"{path}.value.{i}")
                return CIn(attr, attr_type, frozenset(values), negate=op == "not_in")
            case Contains(value=value, attr_ref=ref):
                self._need(attr_type, {Kind.STRING_SET}, "contains", path)
                if ref is not None and self._attr(ref, f"{path}.attr_ref").kind is not Kind.STRING:
                    raise self._abort(f"{path}.attr_ref", "must be a string attribute")
                return CContains(attr, value, ref)
            case ContainsSet(op=op, value=values):
                self._need(attr_type, {Kind.STRING_SET}, op, path)
                return CContainsSet(attr, frozenset(values), "any" if op == "contains_any" else "all")
            case Matches(value=pattern):
                self._need(attr_type, {Kind.STRING}, "matches", path)
                return CMatches(attr, compile_pattern(pattern))
            case InCidr(value=networks):
                self._need(attr_type, {Kind.IP}, "in_cidr", path)
                return CCidr(attr, tuple(ip_network(n) for n in networks))
            case Exists():
                # exists is the only leaf that is TRUE on missing data (under negation) or that lifts a
                # deny when data goes missing. Allowed only where a missing attribute removes access.
                if self._permits is not None and negated == self._permits:
                    where = "under negation in a permitting" if negated else "outside negation in a deny"
                    raise self._abort(path, f"exists {where} policy would grant access on missing data")
                return CExists(attr)
            case InTimeWindow(window=w):
                self._need(attr_type, {Kind.DATETIME}, "in_time_window", path)
                if (
                    w.tz_attr is not None
                    and self._attr(w.tz_attr, f"{path}.window.tz_attr").kind is not Kind.STRING
                ):
                    raise self._abort(f"{path}.window.tz_attr", "must be a string attribute")
                return CWindow(
                    attr,
                    frozenset(_WEEKDAYS.index(d) for d in w.days),
                    time.fromisoformat(w.start),
                    time.fromisoformat(w.end),
                    ZoneInfo(w.tz) if w.tz is not None else None,
                    w.tz_attr,
                )
        raise self._abort(path, "unsupported node")  # pragma: no cover (the model union is closed)

    def _need(self, attr_type: AttrType, kinds: set[Kind], op: str, path: str) -> None:
        if attr_type.kind not in kinds:
            allowed = ", ".join(sorted(k.value for k in kinds))
            raise self._abort(path, f"operator {op} needs a {allowed} attribute, not {attr_type.kind.value}")

    def _enum_member(self, attr_type: AttrType, value: str, path: str) -> None:
        if attr_type.kind is Kind.ENUM and value not in attr_type.values:
            raise self._abort(
                path, f"{value!r} is not a {attr_type.enum_name} (one of {', '.join(attr_type.values)})"
            )

    def _compare(self, node: Compare, attr_type: AttrType, path: str) -> CCompare:
        if attr_type.kind is Kind.STRING_SET:
            raise self._abort(path, f"operator {node.op} does not apply to a set; use contains")
        if node.op in _ORDER_OPS and not (attr_type.kind in _ORDERED_KINDS or attr_type.ordered):
            raise self._abort(
                path, f"operator {node.op} needs an ordered attribute, not {attr_type.kind.value}"
            )
        if node.attr_ref is not None:
            ref_type = self._attr(node.attr_ref, f"{path}.attr_ref")
            if ref_type != attr_type:
                raise self._abort(
                    f"{path}.attr_ref", f"type {_name(ref_type)} differs from {_name(attr_type)}"
                )
            return CCompare(node.attr, node.op, attr_type, ref=node.attr_ref)
        if node.value is None:  # excluded by the model validator
            raise self._abort(path, "value or attr_ref is required")
        return CCompare(
            node.attr, node.op, attr_type, value=self._literal(attr_type, node.value, f"{path}.value")
        )

    def _literal(self, attr_type: AttrType, value: str | bool | int, path: str) -> AttributeValue:
        kind = attr_type.kind
        # bool is a subclass of int: check it first, so true never passes as the integer 1.
        if kind is Kind.BOOL:
            if isinstance(value, bool):
                return value
        elif kind is Kind.INT:
            if isinstance(value, int) and not isinstance(value, bool):
                return value
        elif isinstance(value, str):
            parsed = self._parse_text(attr_type, value, path)
            if parsed is not None:
                return parsed
        raise self._abort(path, f"literal {value!r} is not a valid {_name(attr_type)}")

    def _parse_text(self, attr_type: AttrType, value: str, path: str) -> AttributeValue | None:
        match attr_type.kind:
            case Kind.STRING:
                return value
            case Kind.ENUM:
                self._enum_member(attr_type, value, path)
                return value
            case Kind.DECIMAL:
                try:
                    number = Decimal(value)
                except InvalidOperation:
                    return None
                return number if number.is_finite() else None
            case Kind.DATETIME:
                try:
                    moment = datetime.fromisoformat(value)
                except ValueError:
                    return None
                return moment if moment.tzinfo is not None else None
            case Kind.IP:
                try:
                    return ip_address(value)
                except ValueError:
                    return None
        return None


def _name(attr_type: AttrType) -> str:
    return attr_type.enum_name or attr_type.kind.value


def _size(node: CNode) -> tuple[int, int]:
    match node:
        case CAll(children=kids) | CAny(children=kids):
            sizes = [_size(k) for k in kids]
            return 1 + max(d for d, _ in sizes), 1 + sum(n for _, n in sizes)
        case CNot(child=child):
            depth, count = _size(child)
            return depth + 1, count + 1
        case _:
            return 1, 1


def compile_policy(
    versioned: VersionedPolicy,
    conditions: Mapping[str, NamedCondition],
    catalog: Mapping[str, AttrType] = CATALOG,
) -> CompiledPolicy:
    """Compile one policy against the named conditions; raises ``CompileError``."""
    issues: list[CompileIssue] = []
    compiled = _compile_policy(versioned, conditions, catalog, issues, f"policies.{versioned.policy.id}")
    if issues or compiled is None:
        raise CompileError(issues)
    return compiled


def _compile_policy(
    versioned: VersionedPolicy,
    conditions: Mapping[str, NamedCondition],
    catalog: Mapping[str, AttrType],
    issues: list[CompileIssue],
    path: str,
) -> CompiledPolicy | None:
    policy = versioned.policy
    condition: CNode | None = None
    if policy.condition is not None:
        before = len(issues)
        types = policy.target.resource_types
        compiler = _PolicyCompiler(
            conditions,
            catalog,
            issues,
            permits=policy.effect.value != "deny",
            resource_types=None
            if "*" in types
            else frozenset(t for t in types if isinstance(t, ResourceType)),
        )
        condition = compiler.compile(policy.condition, f"{path}.condition")
        if len(issues) > before:
            return None
    return CompiledPolicy(
        id=policy.id,
        version=versioned.version,
        tier=policy.tier,
        effect=policy.effect,
        priority=policy.priority,
        condition=condition,
        step_up_max_age=policy.step_up_max_age,
        advice=tuple(policy.advice),
        enabled=policy.enabled,
    )


def compile_release(
    policies: Sequence[VersionedPolicy],
    conditions: Sequence[NamedCondition],
    *,
    release_no: int | None = None,
    catalog: Mapping[str, AttrType] = CATALOG,
) -> CompiledRelease:
    """Compile a whole release or raise ``CompileError`` listing every issue. Disabled policies are
    compiled (so they can be enabled later without surprise) but left out of the index."""
    issues: list[CompileIssue] = []
    if len(policies) > MAX_POLICIES_PER_RELEASE:
        issues.append(
            CompileIssue("policies", f"{len(policies)} policies, more than {MAX_POLICIES_PER_RELEASE}")
        )
    by_name: dict[str, NamedCondition] = {}
    for named in conditions:
        if named.id in by_name:
            issues.append(CompileIssue(f"conditions.{named.id}", "duplicate named condition id"))
        by_name[named.id] = named
    # Every named condition must compile on its own, even if no policy uses it yet.
    for named in conditions:
        _PolicyCompiler(by_name, catalog, issues, permits=None).compile(
            named.condition, f"conditions.{named.id}.condition", (named.id,)
        )

    compiled: list[CompiledPolicy] = []
    seen: set[str] = set()
    for versioned in policies:
        path = f"policies.{versioned.policy.id}"
        if versioned.policy.id in seen:
            issues.append(CompileIssue(path, "duplicate policy id"))
            continue
        seen.add(versioned.policy.id)
        result = _compile_policy(versioned, by_name, catalog, issues, path)
        if result is not None:
            compiled.append(result)
    if issues:
        raise CompileError(_unique(issues))
    return CompiledRelease(release_no, tuple(compiled), _index(compiled, policies))


def _unique(issues: list[CompileIssue]) -> list[CompileIssue]:
    # A named condition used by several policies reports the same issue once.
    return list(dict.fromkeys(issues))


def _index(
    compiled: list[CompiledPolicy], sources: Sequence[VersionedPolicy]
) -> dict[TargetKey, dict[Tier, tuple[CompiledPolicy, ...]]]:
    targets = {v.policy.id: v.policy.target for v in sources}
    index: dict[TargetKey, dict[Tier, list[CompiledPolicy]]] = {}
    for policy in compiled:
        if not policy.enabled:
            continue
        target = targets[policy.id]
        types = list(ResourceType) if target.resource_types == ["*"] else target.resource_types
        actions = list(Action) if target.actions == ["*"] else target.actions
        for resource_type in types:
            for action in actions:
                key = (ResourceType(resource_type), Action(action))
                index.setdefault(key, {}).setdefault(policy.tier, []).append(policy)
    # Evaluation and trace order: priority high to low, then id. Only first-applicable depends on it.
    return {
        key: {tier: tuple(sorted(items, key=lambda p: (-p.priority, p.id))) for tier, items in tiers.items()}
        for key, tiers in index.items()
    }
