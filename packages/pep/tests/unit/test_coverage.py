"""The startup safeguard: any route or mount that is neither protected nor declared stops the app."""

from pathlib import Path

import pytest
from fastapi import APIRouter, FastAPI
from pep_app import build
from starlette.responses import PlainTextResponse
from starlette.staticfiles import StaticFiles

from authz_pep import Mode, RouteCoverageError, check_route_coverage, coverage_problems


@pytest.fixture
def static_dir(tmp_path: Path) -> Path:
    return tmp_path


def test_the_test_app_is_fully_declared(static_dir: Path) -> None:
    app, pep, *_ = build(Mode.DEPENDENCY, static_dir)
    check_route_coverage(app, pep)


def test_every_kind_of_gap_is_reported(static_dir: Path) -> None:
    app, pep, *_ = build(Mode.DEPENDENCY, static_dir)

    @app.get("/undeclared")
    async def undeclared() -> None: ...

    @app.get("/twice", dependencies=[pep.public("a"), pep.session_only("b")])
    async def twice() -> None: ...

    @app.get("/expenses/{expense_id}", dependencies=[pep.protect("read", "expense", id_param="exp")])
    async def wrong_param(expense_id: str) -> None: ...

    nested = APIRouter(prefix="/nested")

    @nested.get("/hidden")
    async def hidden() -> None: ...

    app.include_router(APIRouter(prefix="/outer"), prefix="")
    outer = APIRouter(prefix="/outer")
    outer.include_router(nested)
    app.include_router(outer)

    @app.websocket("/ws-undeclared")
    async def ws_undeclared() -> None: ...

    async def plain(_: object) -> PlainTextResponse:
        return PlainTextResponse("x")

    app.add_route("/plain", plain)
    app.mount("/uploads", StaticFiles(directory=static_dir), name="uploads")
    app.mount("/legacy", FastAPI())

    with pytest.raises(RouteCoverageError) as failure:
        check_route_coverage(app, pep)
    assert sorted(failure.value.problems) == [
        "/expenses/{expense_id}: id_param 'exp' is not a path parameter",
        "/legacy: mounted app is not declared with public_mount",
        "/outer/nested/hidden: 0 declarations, expected exactly 1",
        "/plain: plain Starlette route, dependencies cannot protect it",
        "/twice: 2 declarations, expected exactly 1",
        "/undeclared: 0 declarations, expected exactly 1",
        "/uploads: mounted app is not declared with public_mount",
        "/ws-undeclared: 0 declarations, expected exactly 1",
    ]


def test_documentation_endpoints_count_as_routes(static_dir: Path) -> None:
    """FastAPI's /docs and /openapi.json are plain routes: left on, they fail the check."""
    _, pep, *_ = build(Mode.DEPENDENCY, static_dir)
    app = FastAPI()
    assert coverage_problems(app, pep) == [
        "/openapi.json: plain Starlette route, dependencies cannot protect it",
        "/docs: plain Starlette route, dependencies cannot protect it",
        "/docs/oauth2-redirect: plain Starlette route, dependencies cannot protect it",
        "/redoc: plain Starlette route, dependencies cannot protect it",
    ]


def test_a_protect_declaration_needs_exactly_one_id_source() -> None:
    from authz_pep import Protect  # noqa: PLC0415

    with pytest.raises(ValueError, match="exactly one"):
        Protect("read", "document")
    with pytest.raises(ValueError, match="exactly one"):
        Protect("read", "document", id_param="doc_id", resource_id="fin-042")
    with pytest.raises(ValueError, match="identifier format"):
        Protect("read", "document", resource_id="FIN 042")
