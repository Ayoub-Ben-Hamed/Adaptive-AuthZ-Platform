"""``assess``: run the six rules, cap the sum, map to a level, and project the score after a step-up."""

import dataclasses
from collections.abc import Sequence
from dataclasses import dataclass

from authz_core.model.enums import RiskLevel
from authz_core.risk.rules import RULES, Contribution, RiskContext, RiskRule
from authz_core.risk.settings import LevelThresholds, RiskSettings


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    """The explanation of a score: every rule with its points (also 0), the level, and the projection."""

    user_id: str
    session_id: str | None
    score: int
    level: RiskLevel
    contributions: tuple[Contribution, ...]
    projected_score: int
    projected_level: RiskLevel
    session_active: bool

    def points(self) -> dict[str, int]:
        """Non-zero contributions by rule id, the form scenario files use."""
        return {c.rule: c.points for c in self.contributions if c.points}


def _score(contributions: Sequence[Contribution], settings: RiskSettings) -> int:
    return min(settings.max_score, sum(c.points for c in contributions))


def after_step_up(ctx: RiskContext) -> RiskContext:
    """The context as if the session completed a step-up at ``now``: a recovery is recorded and the
    session's device becomes proven. The same transformation the real event applies (section 4 of
    risk-engine-design.md), so the projection cannot promise more than a step-up delivers."""
    session = ctx.session
    if session is None or not session.active:
        return ctx
    session = dataclasses.replace(session, recoveries=(*session.recoveries, ctx.now))
    user = ctx.user
    if session.device_id is not None:
        user = dataclasses.replace(user, proven_devices={**user.proven_devices, session.device_id: ctx.now})
    return dataclasses.replace(ctx, session=session, user=user)


def assess(
    ctx: RiskContext,
    settings: RiskSettings | None = None,
    thresholds: LevelThresholds | None = None,
    rules: Sequence[RiskRule] = RULES,
) -> RiskAssessment:
    """Pure assessment at ``ctx.now``: no I/O, no clock reads."""
    settings = settings or RiskSettings()
    thresholds = thresholds or LevelThresholds()
    contributions = tuple(rule.contribution(ctx, settings) for rule in rules)
    projected = tuple(rule.contribution(after_step_up(ctx), settings) for rule in rules)
    score, projected_score = _score(contributions, settings), _score(projected, settings)
    return RiskAssessment(
        user_id=ctx.user.user_id,
        session_id=ctx.session.session_id if ctx.session else None,
        score=score,
        level=thresholds.level(score),
        contributions=contributions,
        projected_score=projected_score,
        projected_level=thresholds.level(projected_score),
        session_active=ctx.session is not None and ctx.session.active,
    )
