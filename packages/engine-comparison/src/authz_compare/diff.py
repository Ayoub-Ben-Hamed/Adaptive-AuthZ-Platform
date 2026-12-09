"""Compare our evaluation with Cedar's on the same bag (plan D5): result, deciding policies (by id, versions
dropped), step-up freshness and advice. Risk is not compared: Cedar has none, the combiner is ours."""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from authz_core.policy.trace import EvaluationResult

DISCREPANCIES = Path(__file__).resolve().parents[4] / "tests" / "fixtures" / "engine-discrepancies.json"


class Kind(StrEnum):
    """The four classes of the prompt."""

    BUG_OURS = "bug in our engine"
    BUG_TRANSLATION = "bug in the translation"
    SEMANTIC = "intended semantic difference"
    FEATURE_GAP = "feature gap"


@dataclass(frozen=True, slots=True)
class Summary:
    """What is compared of one evaluation."""

    result: str
    matched: tuple[str, ...]
    max_age: int | None
    advice: tuple[str, ...]

    def as_json(self) -> dict[str, Any]:
        """For the discrepancy file and failure messages."""
        return {
            "result": self.result,
            "matched": list(self.matched),
            "max_age": self.max_age,
            "advice": list(self.advice),
        }


def summary(result: EvaluationResult) -> Summary:
    """The compared fields; ``p5@1`` and ``p5`` are the same policy."""
    return Summary(
        result.result.value,
        tuple(sorted({ref.split("@", 1)[0] for ref in result.matched})),
        min((o.max_age for o in result.obligations), default=None),
        tuple(sorted(result.advice)),
    )


@dataclass(frozen=True, slots=True)
class Discrepancy:
    """A case where the engines disagree."""

    case: str
    ours: Summary
    cedar: Summary


def differ(case: str, ours: EvaluationResult, cedar: EvaluationResult) -> Discrepancy | None:
    """None when both engines agree on every compared field."""
    a, b = summary(ours), summary(cedar)
    return None if a == b else Discrepancy(case, a, b)


def known() -> dict[str, dict[str, Any]]:
    """The classified discrepancies of the fixture, by case id."""
    document = json.loads(DISCREPANCIES.read_text(encoding="utf-8"))
    return {d["case"]: d for d in document["discrepancies"]}


def matches(entry: Mapping[str, Any], found: Discrepancy) -> bool:
    """A listed discrepancy still describes what the engines answer."""
    return bool(entry["ours"] == found.ours.as_json() and entry["cedar"] == found.cedar.as_json())
