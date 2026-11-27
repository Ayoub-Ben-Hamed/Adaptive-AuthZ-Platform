"""The shipped seed files are valid and cover the subjects and resources the decision examples use."""

import json
import shutil
from pathlib import Path

import pytest

from authz_core.model import ResourceType
from authz_pdp.seed.loader import SeedError, read_seed

SEED = Path(__file__).resolve().parents[2] / "seed"


def test_shipped_seed_is_valid_and_complete() -> None:
    data = read_seed(SEED)
    subjects = {s.id for s in data.subjects}
    resources = {r.id: r for r in data.resources}
    assert {"alice", "bob", "carol", "dave", "erin", "frank", "grace", "svc-reporting"} <= subjects
    assert {"fin-042", "fin-900", "exp-1001", "exp-1002", "exp-1003", "payroll-2026-11"} <= resources.keys()
    assert resources["exp-1001"].owner_manager_id == "bob"
    assert resources["exp-1003"].owner_manager_id is None
    assert all((r.type is ResourceType.EXPENSE) == (r.amount is not None) for r in resources.values())


def copy_seed(tmp_path: Path, file: str, mutate: object) -> Path:
    target = tmp_path / "seed"
    shutil.copytree(SEED, target)
    rows = json.loads((target / file).read_text(encoding="utf-8"))
    mutate(rows)  # type: ignore[operator]
    (target / file).write_text(json.dumps(rows), encoding="utf-8")
    return target


@pytest.mark.parametrize(
    ("file", "mutate", "message"),
    [
        ("subjects.json", lambda rows: rows[0].update(department="legal"), "unknown department 'legal'"),
        ("subjects.json", lambda rows: rows[0].update(manager_id="nobody"), "unknown manager"),
        ("subjects.json", lambda rows: rows[0].update(mfa_enrolled="yes"), "[0.mfa_enrolled]"),
        ("resources.json", lambda rows: rows[6].update(amount="1.005"), "[6.amount]"),
        ("resources.json", lambda rows: rows[0].update(owner_manager_id="bob"), "derived"),
        ("devices.json", lambda rows: rows[0].update(user_id="mallory"), "unknown user"),
    ],
)
def test_invalid_seed_names_file_and_field(tmp_path: Path, file: str, mutate: object, message: str) -> None:
    with pytest.raises(SeedError) as info:
        read_seed(copy_seed(tmp_path, file, mutate))
    assert file in str(info.value)
    assert message in str(info.value)
