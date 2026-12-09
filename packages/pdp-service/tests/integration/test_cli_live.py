"""The store commands of ``authz-pdp`` end to end (Module 9 coverage gap): ``audit verify`` exits 0 on an
intact chain and 1 after a row is edited behind the triggers' back (threat T-07's detective control), and
``policy-sim compare`` / ``replay`` run against a stored draft."""

import json
import sys
from datetime import UTC, datetime

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from authz_pdp import cli
from authz_pdp.audit.synthetic import seed
from authz_pdp.seed.loader import load_seed

from .conftest import PDP_DIR
from .test_policy_sim_replay import lower_p5

END = datetime(2026, 11, 23, 9, 0, tzinfo=UTC)


def run(monkeypatch: pytest.MonkeyPatch, engine: AsyncEngine, *args: str) -> int:
    monkeypatch.setenv("AUTHZ_DATABASE_URL", engine.url.render_as_string(hide_password=False))
    monkeypatch.setenv("AUTHZ_REDIS_URL", "redis://127.0.0.1:1")
    monkeypatch.delenv("AUTHZ_OWNER_DATABASE_URL", raising=False)
    monkeypatch.setattr(sys, "argv", ["authz-pdp", *args])
    try:
        cli.main()
    except SystemExit as exc:
        return int(exc.code or 0)
    return 0


async def test_audit_verify_exits_1_after_an_edit_behind_the_triggers(
    fresh_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    await seed(fresh_engine, rows=300, end=END, days=2, seed_value=7)
    assert await _verify(monkeypatch, fresh_engine) == 0
    assert "audit chain OK" in capsys.readouterr().out
    async with fresh_engine.begin() as conn:  # a superuser who turns the triggers off
        await conn.execute(text("SET LOCAL session_replication_role = replica"))
        flipped = await conn.execute(
            text(
                "UPDATE decision_audit SET decision = "
                "CASE WHEN decision = 'DENY' THEN 'ALLOW' ELSE 'DENY' END WHERE seq = 10"
            )
        )
        assert flipped.rowcount == 1
    assert await _verify(monkeypatch, fresh_engine) == 1
    assert "broken at seq 10" in capsys.readouterr().out


def summary(out: str) -> dict[str, object]:
    """The pretty-printed summary object; JSON log lines share stdout with it."""
    start = out.index('{\n  "')
    found, _ = json.JSONDecoder().raw_decode(out[start:])
    assert isinstance(found, dict)
    return found


async def _verify(monkeypatch: pytest.MonkeyPatch, engine: AsyncEngine) -> int:
    import asyncio  # noqa: PLC0415

    return await asyncio.to_thread(run, monkeypatch, engine, "audit", "verify")


async def test_policy_sim_compare_and_replay_from_the_command_line(
    fresh_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import asyncio  # noqa: PLC0415

    from authz_pdp.application.policy_service import PolicyService  # noqa: PLC0415

    await load_seed(fresh_engine, PDP_DIR / "seed")
    draft = await lower_p5(PolicyService(fresh_engine))
    await seed(fresh_engine, rows=200, end=END, days=1, seed_value=3)
    assert (
        await asyncio.to_thread(
            run, monkeypatch, fresh_engine, "policy-sim", "compare", "--candidate", str(draft)
        )
        == 0
    )
    compared = summary(capsys.readouterr().out)
    assert (compared["candidate"], compared["changed_ids"]) == (draft, ["D-20"])
    window = ["--from", "2026-11-22T09:00:00Z", "--to", "2026-11-23T09:00:00Z"]
    code = await asyncio.to_thread(
        run, monkeypatch, fresh_engine, "policy-sim", "replay", "--candidate", str(draft), *window
    )
    assert code == 0
    replayed = summary(capsys.readouterr().out)
    assert replayed["rows"] == 200
