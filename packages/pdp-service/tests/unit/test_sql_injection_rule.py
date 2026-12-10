"""T-11 (threat model): SQL is built with SQLAlchemy Core and bound parameters. A raw ``text()`` or
``exec_driver_sql()`` whose SQL is assembled from values (f-string, ``%``, ``+``, ``.format``) is where an
injection would start, so the rule is static: none in the sources, except the allowlisted DDL whose
identifiers come from the catalog and are matched against a fixed pattern first (``partitions.drop``)."""

import ast
from pathlib import Path

PACKAGES = Path(__file__).resolve().parents[3]
SQL_CALLS = {"text", "exec_driver_sql"}
ALLOWED = {
    # Identifiers of monthly partitions: read from pg_inherits, checked against _MONTHLY before use.
    ("pdp-service/src/authz_pdp/audit/partitions.py", "drop"),
    # Partition and parent names formatted from a date and two table constants.
    ("pdp-service/src/authz_pdp/audit/partitions.py", "create_month"),
    # The scratch database name, checked by _scratch_url's pattern before this line runs.
    ("pdp-service/src/authz_pdp/cli.py", "_seed_synthetic"),
    # Index names and definitions from module constants (benchmark on a scratch database).
    ("pdp-service/src/authz_pdp/audit/bench.py", "set_indexes"),
    # A constant EXPLAIN prefix over a statement compiled by SQLAlchemy; its values stay bound parameters.
    ("pdp-service/src/authz_pdp/audit/bench.py", "execute"),
}


def _built(node: ast.expr) -> bool:
    """SQL assembled from parts rather than a literal."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Mod):
        return True
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"


def violations(source: str, path: str) -> list[str]:
    """``path:line in function`` for every built SQL string passed to a raw SQL call."""
    tree = ast.parse(source)
    found: list[str] = []
    for function in ast.walk(tree):
        if not isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        for node in ast.walk(function):
            if not (isinstance(node, ast.Call) and node.args):
                continue
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if name in SQL_CALLS and _built(node.args[0]) and (path, function.name) not in ALLOWED:
                found.append(f"{path}:{node.lineno} in {function.name}")
    return found


def test_t11_no_sql_is_built_from_values() -> None:
    found: list[str] = []
    for file in sorted(PACKAGES.glob("*/src/**/*.py")):
        path = file.relative_to(PACKAGES).as_posix()
        found += violations(file.read_text(encoding="utf-8"), path)
    assert found == []


def test_t11_the_rule_catches_a_planted_injection() -> None:
    planted = (
        "async def find(conn, name):\n"
        "    return await conn.execute(text(f\"SELECT 1 FROM t WHERE n = '{name}'\"))\n"
    )
    assert violations(planted, "x.py") == ["x.py:2 in find"]
    concatenated = "def q(conn, n):\n    conn.exec_driver_sql('DROP TABLE ' + n)\n"
    assert violations(concatenated, "x.py") == ["x.py:2 in q"]
    bound = 'def q(conn, n):\n    conn.execute(text("SELECT 1 WHERE n = :n"), {"n": n})\n'
    assert violations(bound, "x.py") == []
