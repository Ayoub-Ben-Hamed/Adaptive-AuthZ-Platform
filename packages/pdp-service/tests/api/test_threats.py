"""Threat tests of docs/threat-model.md that had no test before Module 9 (S-9-52 onward). Each one attacks the
mitigation directly; the model records that each failed once with its mitigation disabled (sabotage check).
Threats already proven elsewhere are referenced in the model, not repeated here."""

import hashlib
import hmac
import json
import time
from typing import Any

import httpx
import pytest

from authz_core.model import AuthorizationRequest
from authz_core.model.enums import PolicyResult
from authz_core.policy.combining import evaluate
from authz_core.policy.compiler import VersionedPolicy, compile_release
from authz_core.policy.model import Policy, Tier
from authz_pdp.adapters.kv import MemoryKv
from authz_pdp.application.caches import RateLimiter, request_hash
from authz_pdp.security import admin as admin_security
from authz_pdp.security import api_keys
from authz_pdp.security import pep as pep_security
from authz_pdp.settings import Settings

from .harness import DATA_CENTER, OFFICE, PEP_KEY, TOR, Pdp, seed_release
from .test_events_errors import ADMIN, KEY, URL, app_settings, client_for

RELEASE = seed_release()


# T-02 type confusion ------------------------------------------------------------------------------------


def _case(case_id: str) -> dict[str, Any]:
    from authz_core.policy.codec import decode_attributes  # noqa: PLC0415

    from .sim_harness import FIXTURE  # noqa: PLC0415

    cases = json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]
    return dict(decode_attributes(next(c for c in cases if c["id"] == case_id)["attributes"]))


@pytest.mark.parametrize(
    ("case_id", "path", "value"),
    [
        ("D-20", "resource.amount", "300.00"),  # a string where a decimal is expected
        ("D-20", "resource.amount", 300.0),  # a float
        ("D-20", "resource.amount", True),  # a bool, which is an int in Python
        ("D-21", "subject.groups", ["finance-directors"]),  # a list where a frozenset is expected
        ("D-02", "subject.department", 7),  # an int where a string is expected
        ("D-02", "resource.sensitivity", "medium"),  # not a member of the enum
    ],
)
def test_t02_a_leaf_reading_a_value_of_the_wrong_type_errors_and_never_permits(
    case_id: str, path: str, value: Any
) -> None:
    """``checked()`` compares the catalog type, ``bool`` before ``int``: a wrong type is INDETERMINATE."""
    attrs = _case(case_id) | {path: value}
    result = evaluate(RELEASE, attrs)
    assert result.result is not PolicyResult.PERMIT
    assert any(t.error == "AttributeTypeError" for t in result.trace), [
        (t.policy, t.error) for t in result.trace
    ]


@pytest.mark.parametrize("value", [1, "true", "True"])
def test_t02_the_pipeline_reads_its_flags_as_true_only(value: Any) -> None:
    """Break-glass and step-up possibility are read with ``is True``: 1 or "true" opens neither."""
    from authz_core.decision.combiner import RiskView  # noqa: PLC0415
    from authz_core.decision.pipeline import decide, step_up_state  # noqa: PLC0415
    from authz_core.model import RiskLevel  # noqa: PLC0415

    attrs = _case("D-31") | {"env.break_glass": value}  # erin from home with an incident ticket
    trace = decide(attrs, RELEASE, RiskView(RiskLevel.LOW, None))
    assert trace.evaluation.tier is not Tier.BREAK_GLASS
    assert trace.outcome.decision.value == "DENY"
    assert step_up_state(_case("D-02") | {"subject.mfa_enrolled": value}).possible is False


# T-03 replay of authorization requests ------------------------------------------------------------------


async def test_t03_a_replayed_request_is_decided_on_the_state_of_now() -> None:
    """A captured ALLOW request replayed after logout is denied: decisions are never reused across state
    changes (the cache key holds generation, epoch and risk level; the session check runs first)."""
    pdp = Pdp()
    await pdp.login("alice")
    captured = pdp.body("alice", "document", "fin-042", "read")
    assert (await pdp.post(captured)).json()["decision"] == "ALLOW"
    from authz_core.model import AuthEventType  # noqa: PLC0415

    await pdp.event(AuthEventType.LOGOUT, "alice")
    replayed = (await pdp.post(captured)).json()
    assert (replayed["decision"], replayed["reasons"]) == ("DENY", ["SESSION_ENDED"])


# T-04 cache poisoning -----------------------------------------------------------------------------------


def test_t04_every_request_field_is_part_of_the_cache_key() -> None:
    """Change any one field and the key changes: no request can be served another request's decision."""
    base = Pdp().body(
        "svc-reporting", "document", "fin-042", "read", ip=DATA_CENTER, channel="api", ticket="INC-0"
    )
    variants: dict[str, Any] = {
        "subject": {"id": "alice"},
        "resource": {"type": "document", "id": "sales-210"},
        "action": "update",
    }
    context_variants: dict[str, Any] = {
        "ip": OFFICE,
        "session_id": "s-other",
        "device_id": "dev-other",
        "acr": "mfa",
        "auth_time": "2026-11-23T08:00:00+00:00",
        "channel": "web",
        "break_glass": True,
        "ticket_id": "INC-1",
    }
    reference = request_hash(AuthorizationRequest.model_validate_json(json.dumps(base)))
    for name, value in variants.items():
        changed = base | {name: value}
        assert request_hash(AuthorizationRequest.model_validate_json(json.dumps(changed))) != reference, name
    for name, value in context_variants.items():
        changed = base | {"context": base["context"] | {name: value}}
        assert request_hash(AuthorizationRequest.model_validate_json(json.dumps(changed))) != reference, name


async def test_t04_an_allow_cached_for_one_network_is_not_served_to_another() -> None:
    pdp = Pdp()
    await pdp.login("svc-reporting", ip=DATA_CENTER, device=None)
    inside = await pdp.ask(
        "svc-reporting", "document", "fin-042", "read", ip=DATA_CENTER, channel="api", device=None
    )
    again = await pdp.ask(
        "svc-reporting", "document", "fin-042", "read", ip=DATA_CENTER, channel="api", device=None
    )
    outside = await pdp.ask(
        "svc-reporting", "document", "fin-042", "read", ip=TOR, channel="api", device=None
    )
    assert (inside["decision"], again["decision"]) == ("ALLOW", "ALLOW")
    assert pdp.audit.records[1].cache_hit  # the second request really was a cache hit
    assert outside["decision"] == "DENY"  # P9 needs the data center; no cached ALLOW leaked


# T-05 risk manipulation through events ------------------------------------------------------------------


async def test_t05_a_pep_key_cannot_send_events() -> None:
    """A PEP that could send STEP_UP_SUCCESS could lower the risk of the user it is asking about."""
    async with await client_for(app_settings()) as client:
        response = await client.post(
            URL, content="{}", headers={"X-Api-Key": PEP_KEY, "Content-Type": "application/json"}
        )
        assert response.status_code == 401
        admin = await client.post(URL, content="{}", headers=ADMIN | {"Content-Type": "application/json"})
        assert admin.status_code == 403


async def test_t05_t08_the_producer_is_rate_limited() -> None:
    settings = app_settings()
    client = await client_for(settings)
    transport = client._transport
    assert isinstance(transport, httpx.ASGITransport)
    app = transport.app
    app.state.event_rate_limiter = RateLimiter(MemoryKv(lambda: 0.0), 2)  # type: ignore[attr-defined]
    async with client:
        statuses = [
            (
                await client.post(
                    URL, content="{}", headers={"X-Api-Key": KEY, "Content-Type": "application/json"}
                )
            ).status_code
            for _ in range(3)
        ]
    assert statuses[:2] != [429, 429]
    assert statuses[2] == 429


# T-08 denial of service: the event loop stays free -----------------------------------------------------
# T-09 regular expression denial of service ---------------------------------------------------------------


def test_t09_a_backtracking_pattern_matches_in_linear_time() -> None:
    """``^(a|aa)*$`` passes the Module 2 heuristic. With Python's re it took 45 ms on 29 characters and
    roughly doubles with every two more; with RE2 256 characters take well under a millisecond."""
    doc = {
        "id": "p-redos",
        "description": "a pattern that backtracks exponentially in re",
        "tier": "STANDARD",
        "target": {"resource_types": ["ops_console"], "actions": ["admin"]},
        "effect": "permit",
        "condition": {"attr": "env.ticket_id", "op": "matches", "value": "^(a|aa)*$"},
    }
    release = compile_release([VersionedPolicy(Policy.model_validate_json(json.dumps(doc)), 1)], [])
    attrs = {"action": "admin", "resource.type": "ops_console", "env.ticket_id": "a" * 255 + "b"}
    start = time.perf_counter()
    result = evaluate(release, attrs)
    elapsed_ms = (time.perf_counter() - start) * 1000
    assert result.result is PolicyResult.NOT_APPLICABLE
    assert elapsed_ms < 50, elapsed_ms


@pytest.mark.parametrize("pattern", [r"^(a)\1$", r"^(?=a)a$", r"^(?<!b)a$"])
def test_t09_patterns_re2_cannot_run_are_refused_at_validation(pattern: str) -> None:
    doc = {
        "id": "p-backref",
        "description": "x",
        "tier": "STANDARD",
        "target": {"resource_types": ["document"], "actions": ["read"]},
        "effect": "permit",
        "condition": {"attr": "env.ticket_id", "op": "matches", "value": pattern},
    }
    with pytest.raises(ValueError, match="RE2"):
        Policy.model_validate_json(json.dumps(doc))


# T-10 oversized or deeply nested input -------------------------------------------------------------------


@pytest.mark.parametrize("depth", [100, 1000, 5000])
async def test_t10_deeply_nested_json_is_a_400_not_a_crash(depth: int) -> None:
    """Pydantic's JSON parser has a recursion limit: deep nesting is refused as malformed, never a
    RecursionError (a 500) and never a long parse (5,000 levels fit in 16 KiB)."""
    pdp = Pdp()
    nested = "[" * depth + "]" * depth
    body = json.dumps(pdp.body("alice", "document", "fin-042", "read")).replace(
        '"acr": "pwd"', f'"acr": {nested}'
    )
    assert len(body) <= 16_384
    raw = await _post_raw(pdp, body)
    assert raw.status_code == 400, raw.text
    assert (raw.json()["decision"], raw.json()["code"]) == (
        "DENY",
        "INVALID_REQUEST" if depth < 200 else "MALFORMED_JSON",
    )


async def _post_raw(pdp: Pdp, body: str) -> httpx.Response:
    transport = httpx.ASGITransport(app=pdp.app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://pdp") as client:
        return await client.post(
            "/api/v1/authorize",
            content=body,
            headers={"X-Api-Key": PEP_KEY, "Content-Type": "application/json"},
        )


# T-12 timing attacks on secret comparison ----------------------------------------------------------------


def test_t12_every_secret_is_compared_through_compare_digest_on_equal_length_digests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Constant time needs both: ``hmac.compare_digest`` and inputs of equal length (digests), else the
    length leaks. And a PEP key is compared with every configured key, so the position does not leak."""
    calls: list[tuple[int, int]] = []
    real = hmac.compare_digest

    def spy(a: bytes, b: bytes) -> bool:
        calls.append((len(a), len(b)))
        return real(a, b)

    for module in (admin_security, api_keys, pep_security):
        monkeypatch.setattr(module.hmac, "compare_digest", spy)
    settings = app_settings(auditor_user="auditor", auditor_password="auditor-password-xyz")
    basic = "Basic " + __import__("base64").b64encode(b"admin:wrong").decode()
    assert admin_security.check_credentials(settings, basic) is None
    assert admin_security.check_reader(settings, basic) is None
    assert not api_keys.key_matches(settings.event_producer_api_key, "x")
    keys = pep_security.parse_pep_keys(
        Settings(**({"pep_api_keys": "a:" + "k" * 32 + ",b:" + "m" * 32} | _store_urls())).pep_api_keys
    )
    before = len(calls)
    assert pep_security.authenticate_pep(keys, "k" * 32) == "a"  # the first key matches...
    assert len(calls) - before == 2  # ...and the second is compared anyway: no early exit
    assert calls, "no secret went through compare_digest"
    assert all(a == b == hashlib.sha256().digest_size for a, b in calls), calls


def _store_urls() -> dict[str, Any]:
    return {"database_url": "postgresql+asyncpg://u:p@h/d", "redis_url": "redis://h"}


# T-13 secrets handling ------------------------------------------------------------------------------------


def test_t13_settings_never_print_a_secret() -> None:
    secrets = {
        "admin_password": "admin-secret-123456",
        "auditor_password": "auditor-secret-123456",
        "event_producer_api_key": "producer-secret-123456",
        "pep_api_keys": "demo-app:pep-secret-123456789",
        "database_url": "postgresql+asyncpg://authz:db-secret-123456@h/authz",
        "redis_url": "redis://:redis-secret-123456@h/0",
    }
    settings = Settings(auditor_user="auditor", admin_user="admin", **secrets)  # type: ignore[arg-type]
    shown = repr(settings) + str(settings) + json.dumps(settings.model_dump(mode="json"), default=str)
    for value in (
        "admin-secret",
        "auditor-secret",
        "producer-secret",
        "pep-secret",
        "db-secret",
        "redis-secret",
    ):
        assert value not in shown, value


async def test_t13_a_request_never_logs_the_pep_key_or_the_full_ip(capfd: pytest.CaptureFixture[str]) -> None:
    """The real JSON log output (stdout, the production handler) of an allowed, a HIGH and a refused
    request: the decision lines are there, and neither key nor full IP is."""
    pdp = Pdp()  # logging is configured onto the captured stdout here
    await pdp.login("alice")
    await pdp.ask("alice", "document", "fin-900", "read")  # HIGH: audited synchronously
    refused = await pdp.post(
        pdp.body("alice", "document", "fin-042", "read"), headers={"X-Api-Key": "a-wrong-pep-key-0001"}
    )
    assert refused.status_code == 401
    out = capfd.readouterr().out
    assert '"event": "decision"' in out  # the capture works: a missing line would make this test vacuous
    assert PEP_KEY not in out
    assert "a-wrong-pep-key-0001" not in out
    assert OFFICE not in out
    record = json.dumps(pdp.audit.records[-1].detail)
    assert OFFICE not in record  # 198.51.100.10 is stored as 198.51.100.0/24


def test_t13_the_history_scan_finds_a_planted_secret() -> None:
    import importlib.util  # noqa: PLC0415
    from pathlib import Path  # noqa: PLC0415

    path = Path(__file__).resolve().parents[4] / "tools" / "scan_history.py"
    spec = importlib.util.spec_from_file_location("scan_history", path)
    assert spec is not None
    assert spec.loader is not None
    scan = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scan)
    header = "-----BEGIN RSA PRIVATE KEY-----"
    assert scan.PATTERNS["private key"].search(header + "\n" + "MIIEow" * 10)
    assert not scan.PATTERNS["private key"].search(header)  # a name, not a key
    assert scan.PATTERNS["aws access key"].search("AKIA" + "A" * 16)
    assert scan.PATTERNS["password in url"].search("postgresql://authz:s3cr3tvalue@db/authz")
    assert not scan.PATTERNS["password in url"].search("postgresql://authz:change-me@db/authz")
