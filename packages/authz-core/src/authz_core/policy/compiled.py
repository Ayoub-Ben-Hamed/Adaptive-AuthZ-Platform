"""The in-memory form of a release: frozen nodes with pre-parsed literals and an index by target."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import time
from ipaddress import IPv4Network, IPv6Network
from typing import Literal
from zoneinfo import ZoneInfo

from authz_core.model.enums import Action, ResourceType
from authz_core.pip.attributes import AttributeValue
from authz_core.policy.catalog import AttrType
from authz_core.policy.model import PolicyEffect, Tier
from authz_core.policy.patterns import Pattern

CompareOp = Literal["eq", "neq", "gt", "gte", "lt", "lte"]


@dataclass(frozen=True, slots=True)
class CCompare:
    """``attr op literal`` or ``attr op other_attr``; ``attr_type`` is the catalog type of both sides."""

    attr: str
    op: CompareOp
    attr_type: AttrType
    value: AttributeValue | None = None
    ref: str | None = None


@dataclass(frozen=True, slots=True)
class CIn:
    """``attr in values`` (``negate`` for not_in)."""

    attr: str
    attr_type: AttrType
    values: frozenset[str]
    negate: bool


@dataclass(frozen=True, slots=True)
class CContains:
    """A string set contains a literal or the value of another attribute."""

    attr: str
    value: str | None = None
    ref: str | None = None


@dataclass(frozen=True, slots=True)
class CContainsSet:
    """A string set contains any or all of the literals."""

    attr: str
    values: frozenset[str]
    mode: Literal["any", "all"]


@dataclass(frozen=True, slots=True)
class CMatches:
    """A string fully matches a pre-compiled pattern."""

    attr: str
    pattern: Pattern


@dataclass(frozen=True, slots=True)
class CCidr:
    """An IP is inside one of the networks."""

    attr: str
    networks: tuple[IPv4Network | IPv6Network, ...]


@dataclass(frozen=True, slots=True)
class CExists:
    """The attribute is present."""

    attr: str


@dataclass(frozen=True, slots=True)
class CWindow:
    """A datetime is inside local ``[start, end)`` on one of ``days`` (0 = Monday)."""

    attr: str
    days: frozenset[int]
    start: time
    end: time
    tz: ZoneInfo | None
    tz_attr: str | None


@dataclass(frozen=True, slots=True)
class CAll:
    """Kleene AND."""

    children: tuple[CNode, ...]


@dataclass(frozen=True, slots=True)
class CAny:
    """Kleene OR."""

    children: tuple[CNode, ...]


@dataclass(frozen=True, slots=True)
class CNot:
    """Kleene NOT."""

    child: CNode


type CLeaf = CCompare | CIn | CContains | CContainsSet | CMatches | CCidr | CExists | CWindow
type CNode = CAll | CAny | CNot | CLeaf


@dataclass(frozen=True, slots=True)
class CompiledPolicy:
    """One policy version ready to evaluate. ``condition`` None means "always TRUE within the target"."""

    id: str
    version: int
    tier: Tier
    effect: PolicyEffect
    priority: int
    condition: CNode | None
    step_up_max_age: int | None
    advice: tuple[str, ...]
    enabled: bool

    @property
    def ref(self) -> str:
        """``id@version``: the form stored in releases and audit records."""
        return f"{self.id}@{self.version}"

    @property
    def permits(self) -> bool:
        """True for permit and step_up policies."""
        return self.effect is not PolicyEffect.DENY


type TargetKey = tuple[ResourceType, Action]


@dataclass(frozen=True, slots=True)
class CompiledRelease:
    """A compiled, immutable release; ``index`` maps a target to its policies per tier in evaluation order."""

    release_no: int | None
    policies: tuple[CompiledPolicy, ...]
    index: Mapping[TargetKey, Mapping[Tier, tuple[CompiledPolicy, ...]]] = field(repr=False)

    def candidates(
        self, resource_type: ResourceType, action: Action
    ) -> Mapping[Tier, tuple[CompiledPolicy, ...]]:
        """Policies whose target matches, per tier; empty tiers are absent."""
        return self.index.get((resource_type, action), {})
