"""The enforcement core shared by both PEPs: one declaration, one evaluation, one refusal path."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol

from fastapi import Depends, FastAPI, params
from starlette.exceptions import WebSocketException
from starlette.requests import HTTPConnection, Request
from starlette.responses import Response
from starlette.status import WS_1008_POLICY_VIOLATION

from authz_pep.context import PepContext
from authz_pep.outcome import Allow, Cause, Deny, Outcome, StepUp, Unavailable
from authz_pep.routes import RESOURCE_ID, Declaration, Protect, Public, SessionOnly

SCOPE_KEY = "authz_pep"
"""Per-request record of what was enforced, kept in the ASGI scope (one dict per request)."""


class Mode(StrEnum):
    """Who calls the PDP: the route dependency, or the ASGI middleware."""

    DEPENDENCY = "dependency"
    MIDDLEWARE = "middleware"


@dataclass(frozen=True, slots=True)
class Unauthenticated:
    """No session: the PDP is not asked (it would answer SESSION_UNKNOWN anyway)."""


@dataclass(frozen=True, slots=True)
class InvalidResource:
    """The resource id in the path cannot be a PDP identifier: refused locally."""


Refusal = StepUp | Deny | Unavailable | Unauthenticated | InvalidResource
"""Everything that is not permission to continue."""


@dataclass(frozen=True, slots=True)
class Enforced:
    """Proof, stored in the scope, that ``declaration`` was enforced for this request."""

    declaration: Declaration
    allow: Allow | None  # None for Public and SessionOnly


class Decider(Protocol):
    """Anything that answers like ``PdpClient.decide`` (tests use fakes)."""

    async def decide(self, ctx: PepContext, action: str, resource_type: str, resource_id: str) -> Outcome: ...


class PepHooks(Protocol):
    """What the application supplies: its notion of a session, and how a refusal looks to its users."""

    async def context(self, conn: HTTPConnection) -> PepContext | None:
        """Observable context of the caller, or None when there is no valid session."""
        ...

    async def refuse(self, conn: HTTPConnection, rule: Protect | SessionOnly, refusal: Refusal) -> Response:
        """Side effects (end a session, store a pending step-up) and the HTTP response. For websockets the
        response is discarded and the connection closed with 1008."""
        ...


class PepRefused(Exception):  # noqa: N818 (a control-flow signal, not an error)
    """Raised by a guard dependency; the handler installed by ``Pep.install`` returns ``response``."""

    def __init__(self, response: Response) -> None:
        super().__init__("refused by the PEP")
        self.response = response


class Pep:
    """One enforcement point: route declarations, the evaluation, and the refusal path for both modes."""

    def __init__(self, decider: Decider, hooks: PepHooks, mode: Mode = Mode.DEPENDENCY) -> None:
        self.decider = decider
        self.hooks = hooks
        self.mode = mode
        self.public_mounts: dict[str, str] = {}

    # Declarations -----------------------------------------------------------------------------------

    def protect(
        self,
        action: str,
        resource_type: str,
        *,
        id_param: str | None = None,
        resource_id: str | None = None,
        confirm: str | None = None,
    ) -> params.Depends:
        """Dependency for ``dependencies=[...]``: this route needs ``action`` on the resource."""
        dependency: params.Depends = Depends(
            Guard(self, Protect(action, resource_type, id_param, resource_id, confirm))
        )
        return dependency

    def public(self, reason: str) -> params.Depends:
        """Dependency marking a route public; it does nothing but declare."""
        dependency: params.Depends = Depends(Guard(self, Public(reason)))
        return dependency

    def session_only(self, reason: str) -> params.Depends:
        """Dependency for routes that need a session and no decision."""
        dependency: params.Depends = Depends(Guard(self, SessionOnly(reason)))
        return dependency

    def public_mount(self, path: str, reason: str) -> None:
        """Allow one mounted sub-app (static files) at ``path``; every other mount is refused."""
        self.public_mounts[path] = reason

    def install(self, app: FastAPI) -> None:
        """Add the refusal handler and the middleware (enforcing or guarding, by mode)."""
        from authz_pep.middleware import PepMiddleware  # noqa: PLC0415 (import cycle)

        async def handler(_: Request, exc: Exception) -> Response:
            if not isinstance(exc, PepRefused):
                raise exc
            return exc.response

        app.add_exception_handler(PepRefused, handler)
        app.add_middleware(PepMiddleware, pep=self)

    # Evaluation -------------------------------------------------------------------------------------

    async def evaluate(
        self, conn: HTTPConnection, rule: Declaration, path_params: Mapping[str, Any]
    ) -> Enforced | Refusal:
        """Decide one request: public passes, others need a session, protected routes ask the PDP."""
        if isinstance(rule, Public):
            return Enforced(rule, None)
        ctx = await self.hooks.context(conn)
        if ctx is None:
            return Unauthenticated()
        if isinstance(rule, SessionOnly):
            return Enforced(rule, None)
        resource_id = (
            rule.resource_id if rule.resource_id is not None else path_params.get(str(rule.id_param))
        )
        if not isinstance(resource_id, str) or not RESOURCE_ID.fullmatch(resource_id):
            return InvalidResource()
        outcome = await self.decider.decide(ctx, rule.action, rule.resource_type, resource_id)
        if isinstance(outcome, Allow):
            return Enforced(rule, outcome)
        return outcome

    @staticmethod
    def declaration_of(dependency: params.Depends) -> Declaration:
        """The declaration behind a dependency from ``protect``, ``public`` or ``session_only`` (a
        websocket uses it to re-check the same rule later)."""
        guard = dependency.dependency
        if not isinstance(guard, Guard):
            raise TypeError("not a PEP declaration")
        return guard.declaration

    @staticmethod
    def current(conn: HTTPConnection) -> Allow | None:
        """The ALLOW this request was granted (its ``decision_id`` goes into follow-up events)."""
        enforced = conn.scope.get(SCOPE_KEY)
        return enforced.allow if isinstance(enforced, Enforced) else None


class Guard:
    """The dependency behind each declaration. Callable instances are how FastAPI dependencies carry
    data; the coverage check and the middleware find declarations by looking for this class."""

    def __init__(self, pep: Pep, declaration: Declaration) -> None:
        self.pep = pep
        self.declaration = declaration

    async def __call__(self, conn: HTTPConnection) -> None:
        rule = self.declaration
        if isinstance(rule, Public):
            return
        if self.pep.mode is Mode.MIDDLEWARE:
            enforced = conn.scope.get(SCOPE_KEY)
            # Identity, not equality: the route the router ran must be the one the middleware decided for.
            if isinstance(enforced, Enforced) and enforced.declaration is rule:
                return
            await self._refuse(conn, Unavailable(Cause.NOT_ENFORCED))
            return
        result = await self.pep.evaluate(conn, rule, conn.path_params)
        if isinstance(result, Enforced):
            conn.scope[SCOPE_KEY] = result
            return
        await self._refuse(conn, result)

    async def _refuse(self, conn: HTTPConnection, refusal: Refusal) -> None:
        rule = self.declaration
        assert not isinstance(rule, Public), "public routes are never refused"  # noqa: S101 (type narrowing)
        response = await self.pep.hooks.refuse(conn, rule, refusal)
        if conn.scope["type"] == "websocket":
            raise WebSocketException(code=WS_1008_POLICY_VIOLATION)
        raise PepRefused(response)
