"""OriginGuard: refuses cross-origin state-changing requests before anything else runs, PDP included."""

from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Receive, Scope, Send

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class OriginGuard:
    """Pure ASGI, outermost. Browsers send ``Origin`` on every cross-origin POST; one that is not this app
    is refused without reading the body, so a cross-site form cannot even make the PDP count a request.
    Requests without ``Origin`` go on to the CSRF token check in the route."""

    def __init__(self, app: ASGIApp, public_origin: str) -> None:
        self.app = app
        self.public_origin = public_origin

    def _foreign(self, scope: Scope) -> bool:
        origin = dict(scope["headers"]).get(b"origin")
        return origin is not None and origin.decode("latin-1") != self.public_origin

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["method"] not in SAFE_METHODS and self._foreign(scope):
            await PlainTextResponse("cross-origin request refused", status_code=403)(scope, receive, send)
            return
        if scope["type"] == "websocket" and self._foreign(scope):
            # Browsers apply no CORS to websockets: a page on any site could open one with the user's
            # cookies (cross-site websocket hijacking). Checking Origin is the defense.
            await send({"type": "websocket.close", "code": 1008, "reason": ""})
            return
        await self.app(scope, receive, send)
