"""A small app protected by the PEP, with a fake PDP and fake hooks, used by the enforcement tests."""

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from fastapi import APIRouter, FastAPI, Request, WebSocket
from starlette.requests import HTTPConnection
from starlette.responses import JSONResponse, Response
from starlette.staticfiles import StaticFiles

from authz_pep import (
    Allow,
    Deny,
    InvalidResource,
    Mode,
    Outcome,
    Pep,
    PepContext,
    Protect,
    Refusal,
    SessionOnly,
    StepUp,
    Unauthenticated,
    Unavailable,
)

DECISION_ID = uuid.UUID("9b0c1d2e-3f40-4a5b-8c6d-7e8f9a0b1c2d")


@dataclass
class FakePdp:
    """Answers per resource id; ALLOW when nothing is scripted. Records every call."""

    answers: dict[str, Outcome] = field(default_factory=dict)
    calls: list[tuple[str, str, str, str]] = field(default_factory=list)

    async def decide(self, ctx: PepContext, action: str, resource_type: str, resource_id: str) -> Outcome:
        self.calls.append((ctx.subject_id, action, resource_type, resource_id))
        return self.answers.get(resource_id, Allow(DECISION_ID, ("POLICY_PERMIT",)))


@dataclass
class FakeHooks:
    """The session is the ``X-User`` header (tests only); refusals become plain status codes."""

    refusals: list[Refusal] = field(default_factory=list)

    async def context(self, conn: HTTPConnection) -> PepContext | None:
        user = conn.headers.get("x-user")
        if user is None:
            return None
        return PepContext(
            user, f"s-{user}", "198.51.100.10", "pwd", datetime(2026, 11, 23, 8, 55, tzinfo=UTC)
        )

    async def refuse(self, conn: HTTPConnection, rule: Protect | SessionOnly, refusal: Refusal) -> Response:
        self.refusals.append(refusal)
        match refusal:
            case Unauthenticated():
                return JSONResponse({"refusal": "unauthenticated"}, status_code=401)
            case StepUp(max_age=max_age):
                return JSONResponse({"refusal": "step_up", "max_age": max_age}, status_code=401)
            case Deny():
                return JSONResponse({"refusal": "deny"}, status_code=403)
            case Unavailable(cause=cause):
                return JSONResponse({"refusal": "unavailable", "cause": cause}, status_code=503)
            case InvalidResource():
                return JSONResponse({"refusal": "invalid"}, status_code=404)


@dataclass
class Probe:
    """What the endpoints did: the proof that a refused request never reached business code."""

    executed: list[str] = field(default_factory=list)


def build(
    mode: Mode, static_dir: Path, *, install: bool = True
) -> tuple[FastAPI, Pep, FakePdp, FakeHooks, Probe]:
    """The test app: documents (protected by id), a session-only router, a public health check, a protected
    websocket, a public static mount."""
    pdp, hooks, probe = FakePdp(), FakeHooks(), Probe()
    pep = Pep(pdp, hooks, mode)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    read_doc = pep.protect("read", "document", id_param="doc_id")
    documents = APIRouter(prefix="/documents")

    @documents.get("/{doc_id}", dependencies=[read_doc])
    async def read_document(doc_id: str, request: Request) -> dict[str, str]:
        probe.executed.append(f"read {doc_id}")
        allow = Pep.current(request)
        return {"doc": doc_id, "decision_id": str(allow.decision_id if allow else None)}

    @documents.post("/{doc_id}/delete", dependencies=[pep.protect("delete", "document", id_param="doc_id")])
    async def delete_document(doc_id: str) -> dict[str, str]:
        probe.executed.append(f"delete {doc_id}")
        return {"deleted": doc_id}

    account = APIRouter(prefix="/account", dependencies=[pep.session_only("own account page")])

    @account.get("/me")
    async def me() -> dict[str, str]:
        probe.executed.append("me")
        return {"me": "ok"}

    @app.get("/health", dependencies=[pep.public("liveness probe")])
    async def health() -> dict[str, str]:
        return {"status": "UP"}

    @app.websocket("/feed", dependencies=[pep.protect("read", "ops_console", resource_id="ops-console-prod")])
    async def feed(websocket: WebSocket) -> None:
        probe.executed.append("feed")
        await websocket.accept()
        await websocket.send_text("hello")
        await websocket.close()

    app.include_router(documents)
    app.include_router(account)
    app.mount("/static", StaticFiles(directory=static_dir), name="static")
    pep.public_mount("/static", "stylesheets only")
    if install:
        pep.install(app)
    return app, pep, pdp, hooks, probe
