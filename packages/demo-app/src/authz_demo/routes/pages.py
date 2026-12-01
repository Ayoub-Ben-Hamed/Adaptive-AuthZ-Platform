"""Home and health: the only pages without a resource behind them."""

from fastapi import APIRouter, Request
from starlette.responses import Response

from authz_demo.web import demo, page
from authz_pep import Pep


def build(pep: Pep) -> APIRouter:
    """Home (session only) and health (public)."""
    router = APIRouter()

    @router.get("/", dependencies=[pep.session_only("home page: links only, no protected content")])
    async def home(request: Request) -> Response:
        app = demo(request)
        return page(request, "home.html", users=app.users)

    @router.get("/health", dependencies=[pep.public("liveness probe")])
    async def health() -> dict[str, str]:
        return {"status": "UP"}

    return router
