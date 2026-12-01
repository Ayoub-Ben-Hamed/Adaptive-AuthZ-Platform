"""Route coverage: the app refuses to start if any route or mount is neither protected nor declared public
or session-only. Call ``check_route_coverage`` in the lifespan, before serving."""

from fastapi import FastAPI
from fastapi.routing import iter_route_contexts
from starlette.routing import Mount

from authz_pep.enforcement import Pep
from authz_pep.middleware import declarations_of
from authz_pep.routes import Protect


class RouteCoverageError(RuntimeError):
    """Lists every undeclared or misdeclared route."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("route coverage check failed:\n  " + "\n  ".join(problems))
        self.problems = problems


def coverage_problems(app: FastAPI, pep: Pep) -> list[str]:
    """Every route the router can reach, checked against its declarations."""
    problems: list[str] = []
    for ctx in iter_route_contexts(app.routes):
        path = ctx.path or "?"
        if isinstance(ctx.original_route, Mount):
            if path not in pep.public_mounts:
                problems.append(f"{path}: mounted app is not declared with public_mount")
            continue
        if getattr(ctx, "dependant", None) is None:
            problems.append(f"{path}: plain Starlette route, dependencies cannot protect it")
            continue
        rules = declarations_of(ctx)
        if len(rules) != 1:
            problems.append(f"{path}: {len(rules)} declarations, expected exactly 1")
            continue
        rule = rules[0]
        params = set(getattr(ctx, "param_convertors", {}))
        if isinstance(rule, Protect) and rule.id_param is not None and rule.id_param not in params:
            problems.append(f"{path}: id_param {rule.id_param!r} is not a path parameter")
    return problems


def check_route_coverage(app: FastAPI, pep: Pep) -> None:
    """Raise ``RouteCoverageError`` if any route is undeclared or misdeclared."""
    problems = coverage_problems(app, pep)
    if problems:
        raise RouteCoverageError(problems)
