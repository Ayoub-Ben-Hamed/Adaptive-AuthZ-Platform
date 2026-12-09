"""S-9-72: the dependency direction between packages, checked on every import statement of every module.

- ``authz_core`` is pure: no web framework, database, Redis, HTTP client or other project package.
- ``authz_pep`` and ``authz_demo`` talk to the PDP over HTTP only: they import neither ``authz_core`` nor
  ``authz_pdp`` (the PEP sends ids and observable context; privilege data comes from the PIP).
- Nothing in production imports ``authz_compare`` (the Cedar comparison is analysis, not a dependency).
"""

import ast
from pathlib import Path

import pytest

PACKAGES = Path(__file__).resolve().parents[3]
SOURCES = {
    "authz_core": PACKAGES / "authz-core" / "src" / "authz_core",
    "authz_pdp": PACKAGES / "pdp-service" / "src" / "authz_pdp",
    "authz_pep": PACKAGES / "pep" / "src" / "authz_pep",
    "authz_demo": PACKAGES / "demo-app" / "src" / "authz_demo",
}
FORBIDDEN = {
    "authz_core": {
        "fastapi",
        "starlette",
        "sqlalchemy",
        "asyncpg",
        "redis",
        "httpx",
        "alembic",
        "uvicorn",
        "structlog",
        "authz_pdp",
        "authz_pep",
        "authz_demo",
        "authz_compare",
    },
    "authz_pdp": {"authz_pep", "authz_demo", "authz_compare"},
    "authz_pep": {"authz_core", "authz_pdp", "authz_demo", "authz_compare"},
    "authz_demo": {"authz_core", "authz_pdp", "authz_compare"},
}


def imported_roots(source: str) -> set[str]:
    """The top-level package of every import in a module."""
    roots: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            roots |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            roots.add(node.module.split(".")[0])
    return roots


def violations(package: str) -> list[str]:
    out: list[str] = []
    for path in sorted(SOURCES[package].rglob("*.py")):
        bad = imported_roots(path.read_text(encoding="utf-8")) & FORBIDDEN[package]
        out += [f"{path.relative_to(PACKAGES)} imports {name}" for name in sorted(bad)]
    return out


@pytest.mark.parametrize("package", sorted(SOURCES))
def test_s_9_72_dependencies_point_inward(package: str) -> None:
    assert violations(package) == []


@pytest.mark.parametrize(
    ("package", "source"),
    [
        ("authz_core", "import sqlalchemy"),
        ("authz_core", "from fastapi import Request"),
        ("authz_pep", "from authz_core.model import Decision"),
        ("authz_demo", "import authz_pdp.main"),
        ("authz_pdp", "from authz_compare.runner import CedarEvaluator"),
    ],
)
def test_the_rule_catches_a_planted_import(package: str, source: str) -> None:
    assert imported_roots(source) & FORBIDDEN[package]
