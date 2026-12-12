"""``tools/demo.py`` reads its keys from ``.env`` and refuses placeholders. The scenes themselves are checked
live by ``tools/demo.py run`` against a running stack (docs/demo-script.md)."""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[4]


def tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("demo_tool", ROOT / "tools" / "demo.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["demo_tool"] = module  # dataclasses resolve annotations through sys.modules
    spec.loader.exec_module(module)
    return module


ENV = """AUTHZ_PEP_API_KEYS=demo-app:pep-key-0123456789,other:x
AUTHZ_EVENT_PRODUCER_API_KEY=producer-key
AUTHZ_ADMIN_USER=admin
AUTHZ_ADMIN_PASSWORD=admin-pw
AUTHZ_AUDITOR_USER=auditor
AUTHZ_AUDITOR_PASSWORD=auditor-pw
"""


def test_keys_come_from_env(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(ENV, encoding="utf-8")
    keys = tool().Keys.load(tmp_path / ".env")
    assert keys.pep == "pep-key-0123456789"
    assert keys.admin == ("admin", "admin-pw")
    assert keys.auditor == ("auditor", "auditor-pw")


def test_a_placeholder_stops_the_demo(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(ENV.replace("admin-pw", "change-me"), encoding="utf-8")
    with pytest.raises(SystemExit, match="AUTHZ_ADMIN_PASSWORD"):
        tool().Keys.load(tmp_path / ".env")
