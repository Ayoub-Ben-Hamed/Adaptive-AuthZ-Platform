"""Cedar as an evaluator with our result type: ``cedar_evaluate(bag) -> EvaluationResult`` (plan D5).

Cedar answers Allow or Deny with the determining policies. Our metadata rides in annotations, which Cedar
does not return (they have no effect on evaluation), so the runner reads them from the policy files:
``@tier``, ``@step_up`` (the obligation's max age) and ``@advice``. A forbid named ``<id>#unknown`` is the
third truth value of a guardrail: its condition was neither true nor false (plan D3 rule 4).
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from authz_compare.engine import CedarAnswer, CedarEngine
from authz_compare.mapping import to_cedar
from authz_core.model.decision import StepUpObligation
from authz_core.model.enums import PolicyResult
from authz_core.pip.attributes import AttributeValue
from authz_core.policy.model import Tier
from authz_core.policy.trace import EvaluationResult

CEDAR_DIR = Path(__file__).resolve().parents[2] / "cedar"
UNKNOWN = "#unknown"

_ANNOTATION = re.compile(r'@(\w+)\("([^"]*)"\)')
_EFFECT = re.compile(r"\b(permit|forbid)\s*\(")
_COMMENT = re.compile(r"//[^\n]*")


@dataclass(frozen=True, slots=True)
class CedarPolicy:
    """One Cedar policy statement and the annotations the runner needs."""

    id: str
    effect: str
    tier: Tier
    step_up: int | None
    advice: tuple[str, ...]
    text: str
    file: str

    @property
    def base_id(self) -> str:
        """Our policy id (without ``#unknown``)."""
        return self.id.removesuffix(UNKNOWN)


def parse(text: str, file: str = "") -> list[CedarPolicy]:
    """Statements of one file. Comments are dropped first: statements end with ``;``."""
    out: list[CedarPolicy] = []
    for raw in _COMMENT.sub("", text).split(";"):
        statement = raw.strip()
        if not statement:
            continue
        notes = dict(_ANNOTATION.findall(statement))
        effect = _EFFECT.search(statement)
        if effect is None or "id" not in notes:
            raise ValueError(f"{file}: a statement without @id or effect")
        out.append(
            CedarPolicy(
                id=notes["id"],
                effect=effect.group(1),
                tier=Tier(notes.get("tier", "STANDARD")),
                step_up=int(notes["step_up"]) if "step_up" in notes else None,
                advice=tuple(notes["advice"].split(",")) if notes.get("advice") else (),
                text=statement + ";",
                file=file,
            )
        )
    return out


def load(directory: Path = CEDAR_DIR / "policies") -> list[CedarPolicy]:
    """Every policy of a directory, files in name order."""
    return [
        p for f in sorted(directory.glob("*.cedar")) for p in parse(f.read_text(encoding="utf-8"), f.name)
    ]


def schema_text() -> str:
    """The Cedar schema of the seed model."""
    return (CEDAR_DIR / "schema.cedarschema").read_text(encoding="utf-8")


class CedarEvaluator:
    """Our evaluator's contract, answered by Cedar."""

    def __init__(self, policies: Sequence[CedarPolicy] | None = None, *, schema: bool = True) -> None:
        self.policies = list(policies) if policies is not None else load()
        self._by_id = {p.id: p for p in self.policies}
        self.policy_text = "\n".join(p.text for p in self.policies)
        self.engine = CedarEngine(self.policy_text, schema_text() if schema else None)

    def evaluate(self, attrs: Mapping[str, AttributeValue]) -> EvaluationResult:
        """Policy-level result of one bag, in our terms."""
        cedar = to_cedar(attrs)
        return self.result(self.engine.decide(cedar.request, cedar.entities))

    def result(self, answer: CedarAnswer) -> EvaluationResult:
        """Map Cedar's answer: Allow is PERMIT; a determining forbid is DENY; only ``#unknown`` forbids or
        errors are INDETERMINATE; nothing is NOT_APPLICABLE (our extended deny-overrides order)."""
        chosen = [self._by_id[i] for i in answer.determining]
        if answer.allowed:
            ages = [p.step_up for p in chosen if p.step_up is not None]
            tiers = {p.tier for p in chosen}
            return EvaluationResult(
                PolicyResult.PERMIT,
                Tier.BREAK_GLASS if Tier.BREAK_GLASS in tiers else Tier.STANDARD,
                tuple(sorted(p.base_id for p in chosen)),
                (StepUpObligation(max_age=min(ages)),) if ages else (),
                tuple(sorted({a for p in chosen for a in p.advice})),
            )
        denies = sorted(p.base_id for p in chosen if p.effect == "forbid" and not p.id.endswith(UNKNOWN))
        if denies:
            return EvaluationResult(PolicyResult.DENY, Tier.GUARDRAIL, tuple(denies), (), ())
        unknown = sorted(p.base_id for p in chosen if p.id.endswith(UNKNOWN))
        if unknown:
            return EvaluationResult(PolicyResult.INDETERMINATE, Tier.GUARDRAIL, tuple(unknown), (), ())
        if answer.errors:
            failed = tuple(sorted({e.removesuffix(UNKNOWN) for e in answer.errors}))
            return EvaluationResult(PolicyResult.INDETERMINATE, None, failed, (), ())
        return EvaluationResult(PolicyResult.NOT_APPLICABLE, None, (), (), ())
