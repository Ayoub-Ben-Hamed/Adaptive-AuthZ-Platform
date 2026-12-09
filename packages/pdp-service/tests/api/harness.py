"""A full PDP without Docker: seed files as the PIP, the in-memory risk store, the in-memory Kv, a fake audit
writer and a settable clock. Every store can be swapped for a failing one."""

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import Any

import httpx

from authz_core.model import AuthEvent, AuthEventType, Resource, ResourceType, Subject
from authz_core.policy.compiled import CompiledRelease
from authz_core.policy.compiler import VersionedPolicy, compile_release
from authz_core.policy.model import NamedCondition, Policy
from authz_core.risk.memory_store import InMemoryRiskStateStore
from authz_core.risk.ports import RiskStateStore
from authz_pdp.adapters.kv import Kv, MemoryKv
from authz_pdp.adapters.postgres.audit import State, Submission
from authz_pdp.application.caches import Caches, RateLimiter
from authz_pdp.application.decision_service import PdpDecisionService
from authz_pdp.application.policy_runtime import PolicyRuntime
from authz_pdp.application.risk_service import RiskService
from authz_pdp.audit.record import AuditRecord
from authz_pdp.main import create_app
from authz_pdp.seed.loader import read_seed
from authz_pdp.settings import Env, Settings
from authz_pdp.simulator.runner import SeedDevices, SeedSubjects

SEED_DIR = Path(__file__).resolve().parents[2] / "seed"
SEED = read_seed(SEED_DIR)
PEP_KEY = "test-pep-key-0123456789"
AUDITOR_PASSWORD = "test-auditor-password"
NOW = datetime(2026, 11, 23, 9, 0, tzinfo=UTC)  # Monday 10:00 Paris
OFFICE, HOME, TOR = "198.51.100.10", "203.0.113.10", "198.51.100.66"
SAO_PAULO, HOSTING, DATA_CENTER = "203.0.113.30", "203.0.113.201", "10.20.1.5"
LAPTOPS = {s.id: f"dev-{s.id}-laptop" for s in SEED.subjects}


def seed_release(exclude: tuple[str, ...] = ()) -> CompiledRelease:
    policies = [
        VersionedPolicy(Policy.model_validate_json(p.read_bytes()), 1)
        for p in sorted((SEED_DIR / "policies").glob("*.json"))
        if p.stem not in exclude
    ]
    conditions = [
        NamedCondition.model_validate_json(p.read_bytes())
        for p in sorted((SEED_DIR / "conditions").glob("*.json"))
    ]
    return compile_release(policies, conditions, release_no=1)


class SeedResources:
    """``ResourceSource`` over the seed files."""

    def __init__(self) -> None:
        self.by_key = {(r.type, r.id): r for r in SEED.resources}

    async def get(self, resource_type: ResourceType, resource_id: str) -> Resource | None:
        return self.by_key.get((resource_type, resource_id))


class MutableSubjects(SeedSubjects):
    """Seed subjects that a test can change (attribute-change scenarios) and count lookups."""

    def __init__(self) -> None:
        super().__init__(SEED)
        self.lookups = 0

    async def get(self, subject_id: str) -> Subject | None:
        self.lookups += 1
        return await super().get(subject_id)

    def change(self, subject_id: str, **changes: Any) -> None:
        current = self._by_id[subject_id]
        self._by_id[subject_id] = current.model_copy(update=changes)


class FakeAudit:
    """The writer's contract without a task: queued records land at once, waited ones are written (or fail,
    with ``fail_sync``) before ``submit`` returns. ``capacity`` bounds the queue like ``audit_queue_size``."""

    def __init__(self, *, fail_sync: bool = False, capacity: int = 10_000) -> None:
        self.sync: list[AuditRecord] = []
        self.queued: list[AuditRecord] = []
        self.fail_sync = fail_sync
        self.capacity = capacity

    def submit(self, record: AuditRecord, *, wait: bool) -> Submission:
        sub = Submission(record, state=State.DONE)
        if not wait and (len(self.queued) < self.capacity or record.decision == "DENY"):
            self.queued.append(record)
            return sub
        sub.future = asyncio.get_running_loop().create_future()
        if self.fail_sync:
            sub.future.set_exception(ConnectionError("audit database unreachable"))
        else:
            self.sync.append(record)
            sub.future.set_result(None)
        return sub

    def replace(self, sub: Submission, record: AuditRecord) -> bool:
        return False

    @property
    def records(self) -> list[AuditRecord]:
        return self.sync + self.queued


class Clock:
    """A settable PDP clock; ``seconds`` feeds the in-memory Kv's expiry."""

    def __init__(self, now: datetime = NOW) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now

    def seconds(self) -> float:
        return self.now.timestamp()


class Pdp:
    """One PDP instance for a test. ``ask`` sends a request through the real HTTP route."""

    def __init__(
        self,
        now: datetime = NOW,
        *,
        store: RiskStateStore | None = None,
        subjects: Any = None,
        resources: Any = None,
        devices: Any = None,
        audit: Any = None,
        release: CompiledRelease | None = None,
        no_release: bool = False,
        kv: Kv | None = None,
        deadline_ms: int = 250,
        rate_limit: int | None = None,
        risk: RiskService | None = None,
    ) -> None:
        self.clock = Clock(now)
        self.store = store or InMemoryRiskStateStore()
        self.subjects = subjects or MutableSubjects()
        self.audit = audit or FakeAudit()
        self.kv = kv or MemoryKv(self.clock.seconds)
        self.caches = Caches(self.kv)
        self.runtime = PolicyRuntime()
        if not no_release:
            self.runtime.swap(release or seed_release(), 1)
        settings = Settings(
            env=Env.TEST,
            database_url="postgresql+asyncpg://unused/unused",  # type: ignore[arg-type]
            redis_url="redis://unused",  # type: ignore[arg-type]
            pep_api_keys=f"demo-app:{PEP_KEY}",  # type: ignore[arg-type]
            auditor_user="auditor",
            auditor_password=AUDITOR_PASSWORD,  # type: ignore[arg-type]
        )
        self.app = create_app(settings, decision_service=None, clock=self.clock)
        ips = self.app.state.ip_table
        devices = devices or SeedDevices(SEED)
        risk = risk or RiskService(self.store, self.subjects, devices, ips)
        self.service = PdpDecisionService(
            subjects=self.subjects,
            resources=resources or SeedResources(),
            devices=devices,
            risk=risk,
            runtime=self.runtime,
            caches=self.caches,
            audit=self.audit,
            ips=ips,
            clock=self.clock,
            deadline_ms=deadline_ms,
            observe=self.app.state.metrics.decision,
        )
        self.app.state.decision_service = self.service
        if rate_limit is not None:
            self.app.state.rate_limiter = RateLimiter(self.kv, rate_limit)

    async def event(
        self,
        type_: AuthEventType,
        user: str,
        *,
        session: str | None = None,
        ip: str = OFFICE,
        device: str | None = None,
        at: datetime | None = None,
    ) -> None:
        await self.store.apply(
            AuthEvent(
                event_id=uuid.uuid4(),
                type=type_,
                user_id=user,
                session_id=session or f"s-{user}",
                ip=ip_address(ip),
                device_id=device,
                occurred_at=at or self.clock.now - timedelta(minutes=10),
                source="test",
            )
        )

    async def login(
        self,
        user: str,
        *,
        session: str | None = None,
        ip: str = OFFICE,
        device: str | None = "default",
        at: datetime | None = None,
    ) -> None:
        await self.event(
            AuthEventType.LOGIN_SUCCESS,
            user,
            session=session,
            ip=ip,
            device=LAPTOPS.get(user) if device == "default" else device,
            at=at,
        )

    def body(
        self,
        subject: str,
        rtype: str,
        rid: str,
        action: str,
        *,
        session: str | None = None,
        ip: str = OFFICE,
        device: str | None = "default",
        acr: str = "pwd",
        auth_age: int = 300,
        channel: str = "web",
        break_glass: bool = False,
        ticket: str | None = None,
    ) -> dict[str, Any]:
        context: dict[str, Any] = {
            "ip": ip,
            "session_id": session or f"s-{subject}",
            "acr": acr,
            "auth_time": (self.clock.now - timedelta(seconds=auth_age)).isoformat(),
            "channel": channel,
            "break_glass": break_glass,
            "ticket_id": ticket,
        }
        dev = LAPTOPS.get(subject) if device == "default" else device
        if dev is not None:
            context["device_id"] = dev
        return {
            "subject": {"id": subject},
            "resource": {"type": rtype, "id": rid},
            "action": action,
            "context": context,
        }

    async def post(self, body: dict[str, Any], headers: dict[str, str] | None = None) -> httpx.Response:
        transport = httpx.ASGITransport(app=self.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://pdp") as client:
            return await client.post(
                "/api/v1/authorize", json=body, headers={"X-Api-Key": PEP_KEY} | (headers or {})
            )

    async def ask(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        response = await self.post(self.body(*args, **kwargs))
        assert response.status_code == 200, response.text
        decision: dict[str, Any] = response.json()
        return decision
