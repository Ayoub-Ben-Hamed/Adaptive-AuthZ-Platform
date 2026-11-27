"""The committed OpenAPI document matches the app, and its examples match the models."""

import json
from pathlib import Path
from typing import Any

from authz_core.model import AuthorizationRequest
from authz_pdp.api.errors import Problem
from authz_pdp.main import create_app
from authz_pdp.settings import Env, Settings

COMMITTED = Path(__file__).resolve().parents[4] / "docs" / "api" / "openapi.json"


def document() -> dict[str, Any]:
    settings = Settings(env=Env.TEST, database_url="postgresql+asyncpg://u/u", redis_url="redis://u")  # type: ignore[arg-type]
    return create_app(settings).openapi()


def test_committed_document_has_not_drifted() -> None:
    committed = json.loads(COMMITTED.read_text(encoding="utf-8"))
    assert committed == document(), "run: uv run authz-pdp openapi"


def test_request_schema_is_published_and_strict() -> None:
    schemas = document()["components"]["schemas"]
    assert schemas["AuthorizationRequest"]["additionalProperties"] is False
    assert schemas["RequestContext"]["additionalProperties"] is False


def test_every_example_validates_against_its_model() -> None:
    authorize = document()["paths"]["/api/v1/authorize"]["post"]
    for example in authorize["requestBody"]["content"]["application/json"]["examples"].values():
        AuthorizationRequest.model_validate_json(json.dumps(example["value"]))
    count = 0
    for status in ("400", "500"):
        for example in authorize["responses"][status]["content"]["application/problem+json"][
            "examples"
        ].values():
            problem = Problem.model_validate(example["value"])
            assert problem.decision == "DENY"
            count += 1
    assert count == 4
