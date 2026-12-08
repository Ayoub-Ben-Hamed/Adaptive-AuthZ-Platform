"""Policy admin API (PAP) under ``/api/v1/admin``: versioned policies and named conditions, releases,
and ``evaluate`` with a trace. HTTP Basic (ADR-027); bodies parsed in JSON mode (ADR-030)."""

import json
from collections.abc import Awaitable, Callable
from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field, ValidationError

from authz_core.model import AUTHORIZE_EXAMPLE, AuthorizationRequest
from authz_core.model.base import RequestModel
from authz_core.model.decision import StepUpObligation
from authz_core.pip import build_attributes
from authz_core.policy.codec import encode_attributes
from authz_core.policy.combining import evaluate
from authz_core.policy.model import NamedCondition, Policy, Tier
from authz_core.policy.trace import EvaluationResult
from authz_pdp.adapters.postgres.policy_store import Kind, StoredVersion
from authz_pdp.api.errors import ApiError, ErrorCode, FieldError, Problem, from_validation_error
from authz_pdp.application.policy_runtime import PolicyRuntime
from authz_pdp.application.policy_service import (
    AlreadyExistsError,
    Change,
    InvalidReleaseError,
    LifecycleError,
    NotFoundError,
    PolicyService,
    PolicyServiceError,
    Published,
    ReleaseInfo,
    StillReferencedError,
    VersionConflictError,
    parse,
)
from authz_pdp.security.admin import refuse_cross_site, require_admin

router = APIRouter(
    prefix="/api/v1/admin", tags=["admin"], dependencies=[Depends(require_admin), Depends(refuse_cross_site)]
)

Actor = Annotated[str, Depends(require_admin)]


class VersionOut(BaseModel):
    """One stored version of a policy or named condition."""

    id: str
    version: int
    deleted: bool
    created_at: datetime
    created_by: str
    content_hash: str
    definition: dict[str, Any]


class WriteOut(VersionOut):
    """A write result: the version now current and the draft release it created (None if nothing changed).
    Nothing is active until the draft is simulated, approved and activated (Module 7)."""

    release: int | None
    release_status: str | None
    generation: int | None


class VersionList(BaseModel):
    """A list of versions."""

    items: list[VersionOut]


class EventOut(BaseModel):
    """One lifecycle event of a release."""

    event: str
    actor: str
    at: datetime
    run_id: UUID | None
    note: str


class ReleaseOut(BaseModel):
    """One immutable release, its lifecycle status and history."""

    release_no: int
    policy_refs: list[str]
    condition_refs: list[str]
    content_hash: str
    created_at: datetime
    created_by: str
    notes: str
    active: bool
    base_release_no: int | None
    status: str
    events: list[EventOut]


class DecisionNoteIn(RequestModel):
    """Body of approve and reject: why (kept in the release's history)."""

    note: str = Field(default="", max_length=500)


class DraftChangeIn(RequestModel):
    """One change of a multi-change draft."""

    kind: Kind
    id: str = Field(min_length=1, max_length=64)
    mode: Literal["create", "update", "delete", "upsert"]
    base_version: int | None = Field(default=None, ge=1)
    body: dict[str, Any] | None = None


class DraftIn(RequestModel):
    """``POST /api/v1/admin/drafts``: several changes in one draft release."""

    changes: list[DraftChangeIn] = Field(min_length=1, max_length=100)
    notes: str = Field(default="", max_length=500)


class ReleaseList(BaseModel):
    """Recent releases and the active pointer."""

    items: list[ReleaseOut]
    active_release: int | None
    generation: int | None


class EvaluateIn(RequestModel):
    """``POST /api/v1/admin/evaluate`` body: an authorization request, optionally against an older release."""

    request: AuthorizationRequest
    release: int | None = Field(default=None, ge=1)


class LeafOut(BaseModel):
    """A leaf of the trace."""

    expr: str
    values: dict[str, str]
    truth: str


class PolicyTraceOut(BaseModel):
    """One candidate policy of the trace."""

    policy: str
    tier: Tier
    outcome: str
    truth: str | None
    leaves: list[LeafOut]
    error: str | None


class EvaluationOut(BaseModel):
    """Policy result (not the final decision: risk is combined in Module 4), the bag and the trace."""

    result: str
    tier: Tier | None
    matched: list[str]
    obligations: list[StepUpObligation]
    advice: list[str]
    release: int | None
    attributes: dict[str, Any]
    trace: list[PolicyTraceOut]


def get_service(request: Request) -> PolicyService:
    """The PolicyService of the app."""
    service: PolicyService = request.app.state.policy_service
    return service


def get_runtime(request: Request) -> PolicyRuntime:
    """The in-memory release holder of the app."""
    runtime: PolicyRuntime = request.app.state.policy_runtime
    return runtime


Service = Annotated[PolicyService, Depends(get_service)]


async def _read[T: BaseModel](request: Request, model: type[T], code: ErrorCode, detail: str) -> T:
    media_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if media_type != "application/json":
        raise ApiError(ErrorCode.UNSUPPORTED_MEDIA_TYPE, "send application/json")
    try:
        return model.model_validate_json(await request.body())
    except ValidationError as exc:
        mapped = from_validation_error(exc)
        if mapped.code is ErrorCode.MALFORMED_JSON:
            raise mapped from exc
        raise ApiError(code, detail, mapped.errors) from exc


def _if_match(request: Request) -> int:
    raw = request.headers.get("if-match")
    if raw is None:
        raise ApiError(ErrorCode.PRECONDITION_REQUIRED, 'send If-Match: "<version>" from the ETag of a read')
    value = raw.strip().removeprefix('"').removesuffix('"')
    if not value.isdigit():
        raise ApiError(ErrorCode.VERSION_CONFLICT, 'If-Match must be a version number such as "3"')
    return int(value)


async def _call[T](action: Awaitable[T]) -> T:
    """Map PolicyService errors to problems."""
    try:
        return await action
    except InvalidReleaseError as exc:
        errors = [FieldError(path=i.path, message=i.message) for i in exc.issues]
        raise ApiError(ErrorCode.INVALID_POLICY, "the resulting release does not compile", errors) from exc
    except VersionConflictError as exc:
        raise ApiError(ErrorCode.VERSION_CONFLICT, str(exc), headers={"ETag": f'"{exc.current}"'}) from exc
    except StillReferencedError as exc:
        raise ApiError(ErrorCode.STILL_REFERENCED, str(exc)) from exc
    except AlreadyExistsError as exc:
        raise ApiError(ErrorCode.ALREADY_EXISTS, str(exc)) from exc
    except NotFoundError as exc:
        raise ApiError(ErrorCode.NOT_FOUND, str(exc)) from exc
    except LifecycleError as exc:
        raise ApiError(ErrorCode(exc.code), str(exc)) from exc
    except PolicyServiceError as exc:  # pragma: no cover (every subclass is mapped above)
        raise ApiError(ErrorCode.ENGINE_FAILURE) from exc


def _version_out(stored: StoredVersion) -> VersionOut:
    return VersionOut(
        id=stored.id,
        version=stored.version,
        deleted=stored.deleted,
        created_at=stored.created_at,
        created_by=stored.created_by,
        content_hash=stored.content_hash,
        definition=stored.definition,
    )


def _write_out(published: Published, kind: Kind, item_id: str, response: Response) -> WriteOut:
    stored = published.versions[(kind, item_id)]
    response.headers["ETag"] = f'"{stored.version}"'
    return WriteOut(
        **_version_out(stored).model_dump(),
        release=published.release.release_no if published.release else None,
        release_status=(None if published.release is None else "active" if published.activated else "draft"),
        generation=published.state.generation if published.release and published.state else None,
    )


def _check_id(body_id: str, path_id: str) -> None:
    if body_id != path_id:
        raise ApiError(
            ErrorCode.INVALID_POLICY,
            "id in the body must equal the id in the path",
            [FieldError(path="id", message=f"expected {path_id!r}")],
        )


_ERRORS: dict[int | str, dict[str, Any]] = {
    status: {"model": Problem} for status in (400, 401, 404, 409, 412, 415, 422, 428)
}


def _crud(kind: Kind, plural: str, model: type[Policy] | type[NamedCondition]) -> None:
    """Register the versioned CRUD routes for one kind (policies or named conditions)."""
    body_doc = {
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": {"$ref": f"#/components/schemas/{model.__name__}"}}},
        }
    }
    invalid = f"the {kind.value} does not match the schema"

    @router.post(
        f"/{plural}",
        status_code=201,
        response_model=WriteOut,
        responses=_ERRORS,
        openapi_extra=body_doc,
        name=f"create_{kind.value}",
    )
    async def create(request: Request, response: Response, service: Service, actor: Actor) -> WriteOut:
        body = await _read(request, model, ErrorCode.INVALID_POLICY, invalid)
        published = await _call(service.apply([Change(kind, body.id, "create", body)], actor))
        response.headers["Location"] = f"{request.url.path}/{body.id}"
        return _write_out(published, kind, body.id, response)

    @router.get(f"/{plural}", response_model=VersionList, name=f"list_{kind.value}s")
    async def list_latest(service: Service, include_deleted: bool = False) -> VersionList:
        rows = await service.latest(kind, include_deleted=include_deleted)
        return VersionList(items=[_version_out(r) for r in rows])

    @router.get(
        f"/{plural}/{{item_id}}", response_model=VersionOut, responses=_ERRORS, name=f"get_{kind.value}"
    )
    async def get_latest(item_id: str, response: Response, service: Service) -> VersionOut:
        stored = await _call(service.get(kind, item_id))
        response.headers["ETag"] = f'"{stored.version}"'
        return _version_out(stored)

    @router.get(
        f"/{plural}/{{item_id}}/versions",
        response_model=VersionList,
        responses=_ERRORS,
        name=f"list_{kind.value}_versions",
    )
    async def history(item_id: str, service: Service) -> VersionList:
        return VersionList(items=[_version_out(v) for v in await _call(service.versions(kind, item_id))])

    @router.get(
        f"/{plural}/{{item_id}}/versions/{{version}}",
        response_model=VersionOut,
        responses=_ERRORS,
        name=f"get_{kind.value}_version",
    )
    async def one_version(item_id: str, version: int, service: Service) -> VersionOut:
        return _version_out(await _call(service.version(kind, item_id, version)))

    @router.put(
        f"/{plural}/{{item_id}}",
        response_model=WriteOut,
        responses=_ERRORS,
        openapi_extra=body_doc,
        name=f"update_{kind.value}",
    )
    async def update(
        item_id: str, request: Request, response: Response, service: Service, actor: Actor
    ) -> WriteOut:
        base = _if_match(request)
        body = await _read(request, model, ErrorCode.INVALID_POLICY, invalid)
        _check_id(body.id, item_id)
        published = await _call(service.apply([Change(kind, item_id, "update", body, base)], actor))
        return _write_out(published, kind, item_id, response)

    @router.delete(f"/{plural}/{{item_id}}", status_code=204, responses=_ERRORS, name=f"delete_{kind.value}")
    async def delete(item_id: str, request: Request, service: Service, actor: Actor) -> Response:
        base = _if_match(request)
        await _call(service.apply([Change(kind, item_id, "delete", base_version=base)], actor))
        return Response(status_code=204)


_crud(Kind.POLICY, "policies", Policy)
_crud(Kind.CONDITION, "conditions", NamedCondition)


async def _set_enabled(
    item_id: str, enabled: bool, *, request: Request, response: Response, service: PolicyService, actor: str
) -> WriteOut:
    base = _if_match(request)
    current = await _call(service.get(Kind.POLICY, item_id))
    if current.version != base:
        raise ApiError(
            ErrorCode.VERSION_CONFLICT,
            f"{item_id} is at version {current.version}",
            headers={"ETag": f'"{current.version}"'},
        )
    body = parse(Kind.POLICY, current.definition).model_copy(update={"enabled": enabled})
    published = await _call(service.apply([Change(Kind.POLICY, item_id, "update", body, base)], actor))
    return _write_out(published, Kind.POLICY, item_id, response)


@router.post("/policies/{item_id}/enable", response_model=WriteOut, responses=_ERRORS)
async def enable_policy(
    item_id: str, request: Request, response: Response, service: Service, actor: Actor
) -> WriteOut:
    """New version with ``enabled: true`` (same version if already enabled)."""
    return await _set_enabled(item_id, True, request=request, response=response, service=service, actor=actor)


@router.post("/policies/{item_id}/disable", response_model=WriteOut, responses=_ERRORS)
async def disable_policy(
    item_id: str, request: Request, response: Response, service: Service, actor: Actor
) -> WriteOut:
    """New version with ``enabled: false``: compiled, but out of the index."""
    return await _set_enabled(
        item_id, False, request=request, response=response, service=service, actor=actor
    )


def _release_out(info: ReleaseInfo) -> ReleaseOut:
    row = info.row
    return ReleaseOut(
        release_no=row.release_no,
        policy_refs=list(row.policy_refs),
        condition_refs=list(row.condition_refs),
        content_hash=row.content_hash,
        created_at=row.created_at,
        created_by=row.created_by,
        notes=row.notes,
        active=info.status.value == "active",
        base_release_no=row.base_release_no,
        status=info.status.value,
        events=[
            EventOut(event=e.event.value, actor=e.actor, at=e.at, run_id=e.run_id, note=e.note)
            for e in info.events
        ],
    )


@router.get("/releases", response_model=ReleaseList)
async def list_releases(service: Service, status: str | None = None) -> ReleaseList:
    """Newest releases first with status and history, and the active pointer; ``status`` filters."""
    infos, state = await service.releases()
    return ReleaseList(
        items=[_release_out(i) for i in infos if status is None or i.status.value == status],
        active_release=state.active_release_no if state else None,
        generation=state.generation if state else None,
    )


@router.get("/releases/{release_no}", response_model=ReleaseOut, responses=_ERRORS)
async def get_release(release_no: int, service: Service) -> ReleaseOut:
    """One release with its status and history."""
    return _release_out(await _call(service.release_info(release_no)))


@router.post("/releases/{release_no}/approve", response_model=ReleaseOut, responses=_ERRORS)
async def approve_release(release_no: int, request: Request, service: Service, actor: Actor) -> ReleaseOut:
    """A draft becomes approved; refused (409 SIMULATION_REQUIRED) without a finished simulation run of
    the draft against its base release."""
    body = await _read(request, DecisionNoteIn, ErrorCode.INVALID_REQUEST, "invalid approval")
    return _release_out(await _call(service.approve(release_no, actor, body.note)))


@router.post("/releases/{release_no}/reject", response_model=ReleaseOut, responses=_ERRORS)
async def reject_release(release_no: int, request: Request, service: Service, actor: Actor) -> ReleaseOut:
    """A draft or approved release is rejected for good."""
    body = await _read(request, DecisionNoteIn, ErrorCode.INVALID_REQUEST, "invalid rejection")
    return _release_out(await _call(service.reject(release_no, actor, body.note)))


@router.post("/releases/{release_no}/activate", response_model=ReleaseList, responses=_ERRORS)
async def activate_release(release_no: int, service: Service, actor: Actor) -> ReleaseList:
    """Activate an approved release whose base is still active (else 409 RELEASE_STALE), or roll back to
    a previously active one. The release is recompiled from its exact versions first."""
    await _call(service.activate_release(release_no, actor))
    return await list_releases(service)


@router.post("/drafts", response_model=ReleaseOut | None, status_code=201, responses=_ERRORS)
async def create_draft(
    request: Request, response: Response, service: Service, actor: Actor
) -> ReleaseOut | None:
    """Several changes in one draft release on top of the active release. 200 with no body if the changes
    change nothing."""
    body = await _read(request, DraftIn, ErrorCode.INVALID_POLICY, "invalid draft")
    changes: list[Change] = []
    for item in body.changes:
        model: type[Policy] | type[NamedCondition] = Policy if item.kind is Kind.POLICY else NamedCondition
        parsed: Policy | NamedCondition | None = None
        if item.mode != "delete":
            if item.body is None:
                raise ApiError(ErrorCode.INVALID_POLICY, f"{item.id}: {item.mode} needs a body")
            try:
                parsed = model.model_validate_json(json.dumps(item.body))
            except ValidationError as exc:
                raise ApiError(
                    ErrorCode.INVALID_POLICY, f"{item.id}: invalid body", from_validation_error(exc).errors
                ) from exc
            _check_id(parsed.id, item.id)
        changes.append(Change(item.kind, item.id, item.mode, parsed, item.base_version))
    published = await _call(service.apply(changes, actor, body.notes))
    if published.release is None or published.release.release_no is None:
        response.status_code = 200
        return None
    return _release_out(await _call(service.release_info(published.release.release_no)))


_EVALUATE_DOC = {
    "requestBody": {
        "required": True,
        "content": {
            "application/json": {
                "schema": {"$ref": "#/components/schemas/EvaluateIn"},
                "examples": {"alice_reads_fin_042": {"value": {"request": AUTHORIZE_EXAMPLE}}},
            }
        },
    }
}


@router.post(
    "/evaluate",
    response_model=EvaluationOut,
    responses=_ERRORS | {503: {"model": Problem}},
    openapi_extra=_EVALUATE_DOC,
)
async def evaluate_request(request: Request, service: Service) -> EvaluationOut:
    """Evaluate one request against the active (or a given) release with a full trace. No side effects."""
    body = await _read(
        request, EvaluateIn, ErrorCode.INVALID_REQUEST, "the request does not match the schema"
    )
    clock: Callable[[], datetime] = request.app.state.clock
    now = clock()
    body.request.check_clock(now)
    if body.release is not None:
        release = await _call(service.compiled_release(body.release))
    else:
        runtime = get_runtime(request)
        if runtime.release is None:
            raise ApiError(ErrorCode.NO_ACTIVE_RELEASE, "no policy release is loaded yet; run authz-pdp seed")
        release = runtime.release
    subjects, resources, devices = request.app.state.pip
    req = body.request
    attrs = build_attributes(
        req,
        await subjects.get(req.subject.id),
        await resources.get(req.resource.type, req.resource.id),
        await devices.get(req.context.device_id) if req.context.device_id else None,
        now,
        network=request.app.state.ip_table.lookup(req.context.ip),
    )
    return _evaluation_out(evaluate(release, attrs), encode_attributes(attrs))


def _evaluation_out(result: EvaluationResult, attributes: dict[str, Any]) -> EvaluationOut:
    return EvaluationOut(
        result=result.result.value,
        tier=result.tier,
        matched=list(result.matched),
        obligations=list(result.obligations),
        advice=list(result.advice),
        release=result.release,
        attributes=attributes,
        trace=[
            PolicyTraceOut(
                policy=t.policy,
                tier=t.tier,
                outcome=t.outcome.value,
                truth=t.truth.value if t.truth else None,
                leaves=[
                    LeafOut(expr=leaf.expr, values=leaf.values, truth=leaf.truth.value) for leaf in t.leaves
                ],
                error=t.error,
            )
            for t in result.trace
        ],
    )
