"""S-9-01 to S-9-51: the decision matrix (``tests/fixtures/decision-matrix.json``) through ``/authorize`` on
the harness. The risk port returns the row's level and projection (or fails, for "unavailable"); sessions,
PIP, cache, combiner and audit are the real ones. Expected outcomes are written by hand."""

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from authz_core.model import Device, RiskLevel, Subject
from authz_core.risk.engine import RiskAssessment
from authz_core.risk.facts import SessionFacts
from authz_core.risk.memory_store import InMemoryRiskStateStore
from authz_pdp.application.risk_service import RiskService
from authz_pdp.simulator.runner import SeedDevices

from .harness import NOW, SEED, MutableSubjects, Pdp

MATRIX: list[dict[str, Any]] = json.loads(
    (Path(__file__).resolve().parents[4] / "tests" / "fixtures" / "decision-matrix.json").read_text(
        encoding="utf-8"
    )
)["rows"]


class FixedRisk(RiskService):
    """The real risk service with the score replaced by the row's level; ``None`` means Redis is down."""

    def __init__(
        self, store: InMemoryRiskStateStore, subjects: MutableSubjects, spec: dict[str, Any], ips: Any
    ) -> None:
        super().__init__(store, subjects, SeedDevices(SEED), ips)
        self.spec = spec

    async def assess_session(
        self, session: SessionFacts, subject: Subject | None, session_device: Device | None, now: datetime
    ) -> RiskAssessment:
        if self.spec.get("available") is False:
            raise RedisConnectionError("risk store down (matrix row)")
        level = RiskLevel(self.spec["level"])
        projected = RiskLevel(self.spec.get("projected_level", level.value))
        return RiskAssessment(session.user_id, session.session_id, 0, level, (), 0, projected, True)


def body(pdp: Pdp, row: dict[str, Any]) -> dict[str, Any]:
    ctx = row["context"]
    return pdp.body(
        row["subject"],
        row["resource"]["type"],
        row["resource"]["id"],
        row["action"],
        **{
            k: v
            for k, v in ctx.items()
            if k in ("ip", "device", "acr", "auth_age", "channel", "break_glass", "ticket")
        },
    )


async def decide(row: dict[str, Any]) -> dict[str, Any]:
    """One row through a fresh harness PDP; the response body."""
    now = datetime.fromisoformat(row["context"].get("now", NOW.isoformat()))
    store, subjects = InMemoryRiskStateStore(), MutableSubjects()
    probe = Pdp(now, store=store, subjects=subjects)  # for the IP table only
    risk = FixedRisk(store, subjects, row["risk"], probe.app.state.ip_table)
    pdp = Pdp(now, store=store, subjects=subjects, risk=risk)
    if row["context"].get("login", True):
        await pdp.login(row["subject"])
    response = await pdp.post(body(pdp, row))
    assert response.status_code == 200, response.text
    answer: dict[str, Any] = response.json()
    return answer


def check(row: dict[str, Any], answer: dict[str, Any]) -> None:
    expected = row["expected"]
    assert (answer["decision"], answer["reasons"]) == (expected["decision"], expected["reasons"]), row["why"]
    ages = [o["max_age"] for o in answer["obligations"] if o["type"] == "STEP_UP"]
    assert ages == ([expected["max_age"]] if "max_age" in expected else []), row["why"]
    assert answer.get("advice", []) == expected.get("advice", []), row["why"]
    if "RISK_CRITICAL" in expected["reasons"]:
        assert {"type": "TERMINATE_SESSION"} in answer["obligations"]


def test_the_matrix_has_at_least_40_rows_and_covers_every_dimension() -> None:
    assert len(MATRIX) >= 40
    assert len({r["id"] for r in MATRIX}) == len(MATRIX)
    assert {r["subject"] for r in MATRIX} >= {s.id for s in SEED.subjects} | {"mallory"}
    assert {r["resource"]["type"] for r in MATRIX} == {"document", "expense", "payroll_export", "ops_console"}
    assert {r["risk"].get("level", "UNAVAILABLE") for r in MATRIX} == {
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
        "UNAVAILABLE",
    }
    assert {r["expected"]["decision"] for r in MATRIX} == {"ALLOW", "STEP_UP", "DENY"}


@pytest.mark.parametrize("row", MATRIX, ids=[f"{r['id']}-{r['why'][:40]}" for r in MATRIX])
async def test_s_9_matrix_row(row: dict[str, Any]) -> None:
    check(row, await decide(row))
