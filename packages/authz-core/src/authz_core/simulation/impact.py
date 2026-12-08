"""The impact report of a replay (Module 7, C9): what would change, for whom, and which policy caused it.

An accumulator: rows are added one at a time, memory grows with distinct subjects and resources, not with
rows. Samples are the first ``SAMPLES_PER_TRANSITION`` changed rows of each transition in replay order
(newest first), so a report is reproducible from the same window.
"""

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from authz_core.model import Effect
from authz_core.policy.trace import EvaluationResult
from authz_core.simulation.replay import NotReplayable, ReplayOutcome

SAMPLES_PER_TRANSITION = 20
TOP = 50
"""Rows per grouping in the stored report; the counts behind them are complete."""

EFFECTS = (Effect.ALLOW, Effect.STEP_UP, Effect.DENY)


def _ids(refs: tuple[str, ...]) -> set[str]:
    return {ref.split("@", 1)[0] for ref in refs}


def culprits(baseline: EvaluationResult, candidate: EvaluationResult) -> tuple[str, ...]:
    """Policies that explain a changed decision: matched in one release and not in the other, or failing
    only in the candidate; failing that, a matched policy whose version differs (same id, new content)."""
    found = _ids(baseline.matched) ^ _ids(candidate.matched)
    base_errors = {t.policy.split("@", 1)[0] for t in baseline.trace if t.error}
    found |= {t.policy.split("@", 1)[0] for t in candidate.trace if t.error} - base_errors
    if not found:
        found = _ids(tuple(set(baseline.matched) ^ set(candidate.matched)))
    return tuple(sorted(found))


@dataclass
class ImpactReport:
    """Counters of a replay. ``to_json`` is what ``simulation_runs.summary`` stores."""

    rows: int = 0
    replayed: int = 0
    reproduced: int = 0
    """Rows where the baseline release decided what the record says: the fidelity of the reconstruction."""
    not_replayable: Counter[str] = field(default_factory=Counter)
    transitions: Counter[tuple[Effect, Effect]] = field(default_factory=Counter)
    reconstructed_rows: int = 0
    reconstructed_paths: Counter[str] = field(default_factory=Counter)
    by_subject: Counter[str] = field(default_factory=Counter)
    by_resource: Counter[str] = field(default_factory=Counter)
    by_policy: Counter[str] = field(default_factory=Counter)
    samples: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    def skip(self, reason: NotReplayable) -> None:
        """A record that cannot be replayed."""
        self.rows += 1
        self.not_replayable[reason.value] += 1

    def add(self, outcome: ReplayOutcome) -> None:
        """One replayed record."""
        self.rows += 1
        self.replayed += 1
        before, after = outcome.baseline.outcome.decision, outcome.candidate.outcome.decision
        self.transitions[(before, after)] += 1
        if before is outcome.inputs.recorded_decision:
            self.reproduced += 1
        if outcome.reconstructed:
            self.reconstructed_rows += 1
            self.reconstructed_paths.update(outcome.reconstructed)
        if before is after:
            return
        request = outcome.inputs.request
        resource = f"{request.resource.type.value}:{request.resource.id}"
        blamed = culprits(outcome.baseline.evaluation, outcome.candidate.evaluation)
        self.by_subject[request.subject.id] += 1
        self.by_resource[resource] += 1
        self.by_policy.update(blamed or ("(none)",))
        bucket = self.samples.setdefault(f"{before.value}->{after.value}", [])
        if len(bucket) < SAMPLES_PER_TRANSITION:
            bucket.append(
                {
                    "decision_id": str(outcome.inputs.decision_id),
                    "decided_at": outcome.inputs.decided_at.isoformat(),
                    "subject": request.subject.id,
                    "resource": resource,
                    "action": request.action.value,
                    "recorded": outcome.inputs.recorded_decision.value,
                    "baseline": {
                        "decision": before.value,
                        "reasons": [r.value for r in outcome.baseline.outcome.reasons],
                        "matched": list(outcome.baseline.evaluation.matched),
                    },
                    "candidate": {
                        "decision": after.value,
                        "reasons": [r.value for r in outcome.candidate.outcome.reasons],
                        "matched": list(outcome.candidate.evaluation.matched),
                    },
                    "culprits": list(blamed),
                    "reconstructed": sorted(outcome.reconstructed),
                }
            )

    @property
    def changed(self) -> int:
        """Replayed rows whose decision differs between the two releases."""
        return sum(n for (a, b), n in self.transitions.items() if a is not b)

    def to_json(self) -> dict[str, Any]:
        """Plain JSON: every cell of the 3 by 3 transition matrix, groupings capped at ``TOP``."""
        return {
            "rows": self.rows,
            "replayed": self.replayed,
            "changed": self.changed,
            "reproduced": self.reproduced,
            "not_replayable": dict(sorted(self.not_replayable.items())),
            "transitions": [
                {"from": a.value, "to": b.value, "count": self.transitions[(a, b)]}
                for a in EFFECTS
                for b in EFFECTS
            ],
            "reconstructed_rows": self.reconstructed_rows,
            "reconstructed_paths": dict(self.reconstructed_paths.most_common()),
            "by_subject": [{"subject": k, "changed": n} for k, n in self.by_subject.most_common(TOP)],
            "by_resource": [{"resource": k, "changed": n} for k, n in self.by_resource.most_common(TOP)],
            "by_policy": [{"policy": k, "changed": n} for k, n in self.by_policy.most_common(TOP)],
        }
