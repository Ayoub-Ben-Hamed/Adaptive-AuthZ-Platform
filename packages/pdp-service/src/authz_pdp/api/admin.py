"""Policy admin API (PAP) under ``/api/v1/admin``: versioned policies and named conditions, releases,
and ``evaluate`` with a trace. HTTP Basic (ADR-027); bodies parsed in JSON mode (ADR-030)."""

from collections.abc import Awaitable, Callable
from datetime import datetime
from typing import Annotated, Any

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
from authz_pdp.adapters.postgres.policy_store import Kind, ReleaseRow, StoredVersion
from authz_pdp.api.errors import ApiError, ErrorCode, FieldError, Problem, from_validation_error
from authz_pdp.application.policy_runtime import PolicyRuntime
from authz_pdp.application.policy_service import (
    AlreadyExistsError,
    Change,
    InvalidReleaseError,
    NotFoundError,
    PolicyService,
    PolicyServiceError,
    Published,
    StillReferencedError,
    VersionConflictError,
    parse,
)
from authz_pdp.security.admin import require_admin

router = APIRouter(prefix="/api/v1/admin", tags=["admin"], dependencies=[Depends(require_admin)])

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
    """A write result: the version now current and the release it activated (None if nothing changed)."""

    release: int | None
    generation: int | None


class VersionList(BaseModel):
    """A list of versions."""

    items: list[VersionOut]


class ReleaseOut(BaseModel):
    """One immutable release."""

    release_no: int
    policy_refs: list[str]
    condition_refs: list[str]
    content_hash: str
    created_at: datetime
    created_by: str
    notes: str
    active: bool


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


def _release_out(row: ReleaseRow, active: int | None) -> ReleaseOut:
    return ReleaseOut(
        release_no=row.release_no,
        policy_refs=list(row.policy_refs),
        condition_refs=list(row.condition_refs),
        content_hash=row.content_hash,
        created_at=row.created_at,
        created_by=row.created_by,
        notes=row.notes,
        active=row.release_no == active,
    )


@router.get("/releases", response_model=ReleaseList)
async def list_releases(service: Service) -> ReleaseList:
    """Newest releases first, with the active pointer."""
    rows, state = await service.releases()
    active = state.active_release_no if state else None
    return ReleaseList(
        items=[_release_out(r, active) for r in rows],
        active_release=active,
        generation=state.generation if state else None,
    )


@router.post("/releases/{release_no}/activate", response_model=ReleaseList, responses=_ERRORS)
async def activate_release(release_no: int, service: Service, actor: Actor) -> ReleaseList:
    """Rollback (or roll forward) by moving the pointer; the release is recompiled first."""
    await _call(service.activate_release(release_no, actor))
    return await list_releases(service)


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
