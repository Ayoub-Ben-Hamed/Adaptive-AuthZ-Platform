"""PepMiddleware: pure ASGI. Enforces in middleware mode; in dependency mode it only denies matched routes
that carry no declaration (routes added after the startup coverage check)."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from fastapi.routing import iter_route_contexts
from starlette.requests import HTTPConnection
from starlette.responses import PlainTextResponse
from starlette.routing import Match, Mount
from starlette.status import WS_1008_POLICY_VIOLATION
from starlette.types import ASGIApp, Receive, Scope, Send

from authz_pep.enforcement import SCOPE_KEY, Enforced, Guard, Mode, Pep
from authz_pep.routes import Declaration, Public


@dataclass(frozen=True, slots=True)
class Undeclared:
    """A matched route or mount without exactly one declaration: always refused."""

    path: str | None


@dataclass(frozen=True, slots=True)
class Resolved:
    """The route the router will run for this scope, its declaration and its path parameters."""

    rule: Declaration | Undeclared
    path_params: Mapping[str, Any]


def declarations_of(route: Any) -> list[Declaration]:
    """Every distinct declaration in the route's dependency tree, router-level dependencies included. The
    same guard listed twice is one declaration (FastAPI resolves it once per request)."""
    found: dict[int, Declaration] = {}
    dependant = getattr(route, "dependant", None)
    stack = list(dependant.dependencies) if dependant is not None else []
    while stack:
        dep = stack.pop()
        if isinstance(dep.call, Guard):
            found[id(dep.call)] = dep.call.declaration
        stack.extend(dep.dependencies)
    return list(found.values())


def resolve(pep: Pep, scope: Scope) -> Resolved | None:
    """Match the scope against the app's effective routes, in the router's order, with the router's own
    regexes (``iter_route_contexts`` is what FastAPI's OpenAPI generator walks). None: no full match, so
    the router answers 404, 405 or a slash redirect and no endpoint runs."""
    app = scope.get("app")
    if app is None:
        return Resolved(Undeclared(None), {})
    for ctx in iter_route_contexts(app.routes):
        match, child = ctx.matches(scope)
        if match is not Match.FULL:
            continue
        path_params = child.get("path_params", {})
        if isinstance(ctx.original_route, Mount):
            reason = pep.public_mounts.get(ctx.path or "")
            return Resolved(Public(reason) if reason else Undeclared(ctx.path), path_params)
        rules = declarations_of(ctx)
        return Resolved(rules[0] if len(rules) == 1 else Undeclared(ctx.path), path_params)
    return None


class PepMiddleware:
    """Pure ASGI middleware: sees ``http`` and ``websocket`` scopes alike and never wraps the response."""

    def __init__(self, app: ASGIApp, pep: Pep) -> None:
        self.app = app
        self.pep = pep

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in {"http", "websocket"}:  # lifespan
            await self.app(scope, receive, send)
            return
        resolved = resolve(self.pep, scope)
        if resolved is None:
            await self.app(scope, receive, send)
            return
        if isinstance(resolved.rule, Undeclared):
            await _reject(scope, receive, send)
            return
        if self.pep.mode is Mode.DEPENDENCY:
            await self.app(scope, receive, send)
            return
        # The router sets path_params later; setting them now lets the hooks build a return path. The
        # router overwrites them with the same values for the route it runs.
        scope["path_params"] = dict(resolved.path_params)
        conn = HTTPConnection(scope)
        result = await self.pep.evaluate(conn, resolved.rule, resolved.path_params)
        if isinstance(result, Enforced):
            scope[SCOPE_KEY] = result
            await self.app(scope, receive, send)
            return
        rule = resolved.rule
        assert not isinstance(rule, Public)  # noqa: S101 (public always evaluates to Enforced)
        response = await self.pep.hooks.refuse(conn, rule, result)
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": WS_1008_POLICY_VIOLATION, "reason": ""})
            return
        await response(scope, receive, send)


async def _reject(scope: Scope, receive: Receive, send: Send) -> None:
    """An undeclared route is a bug in the app, not a user error: a plain 403 and nothing else."""
    if scope["type"] == "websocket":
        await send({"type": "websocket.close", "code": WS_1008_POLICY_VIOLATION, "reason": ""})
        return
    await PlainTextResponse("Forbidden: route not declared", status_code=403)(scope, receive, send)
