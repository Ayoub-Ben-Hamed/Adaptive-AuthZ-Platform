"""S-10-03 and G4: ``tools/init_env.py`` fills every placeholder of the real ``.env.example``, keeps the
passwords consistent between variables and URLs, settings accept the result, and an existing ``.env`` is
never overwritten."""

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

from authz_pdp.settings import Settings

ROOT = Path(__file__).resolve().parents[4]


def tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("init_env", ROOT / "tools" / "init_env.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def written(tmp_path: Path) -> dict[str, str]:
    (tmp_path / ".env.example").write_text(
        (ROOT / ".env.example").read_text(encoding="utf-8"), encoding="utf-8"
    )
    assert tool().main(tmp_path) == 0
    lines = (tmp_path / ".env").read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))


def test_every_placeholder_is_replaced_consistently(tmp_path: Path) -> None:
    env = written(tmp_path)
    assert not [k for k, v in env.items() if "change-me" in v]
    assert f":{env['AUTHZ_APP_DB_PASSWORD']}@" in env["AUTHZ_DATABASE_URL"]
    assert f":{env['POSTGRES_PASSWORD']}@" in env["AUTHZ_OWNER_DATABASE_URL"]
    assert f":{env['REDIS_PASSWORD']}@" in env["AUTHZ_REDIS_URL"]
    assert env["AUTHZ_PEP_API_KEYS"] == f"demo-app:{env['AUTHZ_DEMO_PEP_API_KEY']}"
    assert len({env["POSTGRES_PASSWORD"], env["AUTHZ_APP_DB_PASSWORD"], env["AUTHZ_ADMIN_PASSWORD"]}) == 3
    assert len(env["AUTHZ_DEMO_DEVICE_KEY"]) >= 32


def test_the_pdp_settings_accept_the_file(tmp_path: Path) -> None:
    written(tmp_path)
    settings = Settings(_env_file=tmp_path / ".env")
    assert settings.admin_password is not None


def test_s_10_03_an_existing_env_is_never_overwritten(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".env").write_text("KEEP=1\n", encoding="utf-8")
    assert tool().main(tmp_path) == 1
    assert (tmp_path / ".env").read_text(encoding="utf-8") == "KEEP=1\n"
    assert "not overwritten" in capsys.readouterr().err


def test_a_new_placeholder_without_a_rule_is_an_error() -> None:
    with pytest.raises(ValueError, match="NEW_SECRET"):
        tool().render("NEW_SECRET=change-me\n", {})
