"""S-7-11: the policy simulator cannot reach a writer or bypass the shared decision step. An AST scan of
every module under ``authz_pdp/policy_sim`` refuses the imports and calls that would let it write to the
audit, the caches, the risk store or the policy store, or evaluate outside ``decide``."""

import ast
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parents[2] / "src" / "authz_pdp" / "policy_sim"

FORBIDDEN_MODULES = {
    "authz_pdp.adapters.postgres.audit": "the audit writer",
    "authz_pdp.adapters.kv": "the Kv store",
    "authz_pdp.adapters.redis.risk_store": "the Redis risk store",
    "authz_pdp.application.caches": "the caches",
    "authz_pdp.application.policy_runtime": "the policy runtime",
    "authz_pdp.application.decision_service": "the production decision service",
    "authz_pdp.application.event_ingestion": "event ingestion",
}
FORBIDDEN_NAMES = {
    ("authz_pdp.adapters.postgres.policy_store", n)
    for n in ("insert_version", "insert_release", "activate", "add_event", "lock_writers")
} | {
    ("authz_pdp.application.policy_service", "PolicyService"),
    ("authz_core.policy.combining", "evaluate"),
    ("authz_core.decision.combiner", "combine"),
}
FORBIDDEN_CALLS = {
    "apply",
    "submit",
    "put_decision",
    "put_subject",
    "put_resource",
    "put_device",
    "bump_epoch",
    "swap",
}
"""Attribute calls that only writers have (risk store, audit writer, caches, policy runtime)."""


def violations(source: str, name: str) -> list[str]:
    """Every forbidden import or call in one module's source."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source, name)):
        if isinstance(node, ast.Import):
            found += [
                f"{name}: import {a.name} ({FORBIDDEN_MODULES[a.name]})"
                for a in node.names
                if a.name in FORBIDDEN_MODULES
            ]
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module in FORBIDDEN_MODULES:
                found.append(f"{name}: from {node.module} ({FORBIDDEN_MODULES[node.module]})")
            found += [
                f"{name}: {node.module}.{a.name}"
                for a in node.names
                if (node.module, a.name) in FORBIDDEN_NAMES
            ]
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in FORBIDDEN_CALLS
        ):
            found.append(f"{name}: call .{node.func.attr}(...)")
        elif isinstance(node, ast.Attribute) and node.attr in (
            "insert_version",
            "insert_release",
            "activate",
            "add_event",
        ):
            found.append(f"{name}: store.{node.attr}")
    return found


def test_no_module_of_the_simulator_reaches_a_writer() -> None:
    modules = sorted(PACKAGE.glob("*.py"))
    assert {m.name for m in modules} >= {"ports.py", "service.py", "runs.py", "cli.py"}
    assert [v for m in modules for v in violations(m.read_text(encoding="utf-8"), m.name)] == []


@pytest.mark.parametrize(
    "source",
    [
        "from authz_pdp.adapters.postgres.audit import AuditWriter",
        "import authz_pdp.application.caches",
        "from authz_pdp.adapters.postgres.policy_store import activate",
        "from authz_pdp.application.policy_service import PolicyService",
        "from authz_core.policy.combining import evaluate",
        "async def f(store):\n    await store.apply(event)",
        "async def f(store, conn):\n    await store.add_event(conn, 1, 'approved', 'a')",
    ],
)
def test_s_7_11_the_scan_catches_a_writer(source: str) -> None:
    assert violations(source, "planted.py") != []
