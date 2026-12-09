"""The ``authz-pdp`` commands that need no store (Module 9 coverage gap): exports, the event simulator's exit
code, argument validation. The commands that touch Postgres are in ``integration/test_cli_live.py``."""

import json
import sys
from pathlib import Path

import pytest

from authz_pdp import cli
from authz_pdp.settings import load_settings


def run(monkeypatch: pytest.MonkeyPatch, *args: str) -> int | str:
    """``authz-pdp <args>`` in process: 0 when main returns, else the exit code or the exit message."""
    monkeypatch.setattr(sys, "argv", ["authz-pdp", *args])
    try:
        cli.main()
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, (int, str)) else 0
    return 0


def test_openapi_and_policy_schema_are_written(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert run(monkeypatch, "openapi", "--out", str(tmp_path / "openapi.json")) == 0
    document = json.loads((tmp_path / "openapi.json").read_text(encoding="utf-8"))
    assert "/api/v1/authorize" in document["paths"]
    assert run(monkeypatch, "policy-schema", "--out", str(tmp_path / "policy.json")) == 0
    schema = json.loads((tmp_path / "policy.json").read_text(encoding="utf-8"))
    assert {"Policy", "NamedCondition"} <= set(schema["$defs"])


def test_simulate_passes_known_scenarios_and_fails_unknown_ones(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(monkeypatch, "simulate", "sim-1-normal-day") == 0
    assert "sim-1-normal-day: PASS" in capsys.readouterr().out
    assert run(monkeypatch, "simulate", "sim-404") == 1
    assert "unknown scenario: sim-404" in capsys.readouterr().err


def test_replay_needs_zoned_times(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in {
        "AUTHZ_DATABASE_URL": "postgresql+asyncpg://unused:unused@127.0.0.1:1/unused",
        "AUTHZ_REDIS_URL": "redis://127.0.0.1:1",
    }.items():
        monkeypatch.setenv(name, value)
    code = run(
        monkeypatch,
        "policy-sim",
        "replay",
        "--candidate",
        "2",
        "--from",
        "2026-11-01T00:00:00",
        "--to",
        "2026-11-02T00:00:00Z",
    )
    assert code == "--from and --to need a zone, such as 2026-11-01T00:00:00Z"


def test_a_scratch_database_name_is_letters_digits_and_underscores(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUTHZ_DATABASE_URL", "postgresql+asyncpg://u:p@127.0.0.1:1/authz")
    monkeypatch.setenv("AUTHZ_REDIS_URL", "redis://127.0.0.1:1")
    settings = load_settings()
    with pytest.raises(SystemExit, match="letters, digits and underscores"):
        cli._scratch_url(settings, 'bench"; DROP DATABASE authz; --')
    assert cli._scratch_url(settings, "authz_bench").endswith("/authz_bench")
