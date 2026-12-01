"""Gather facts, the subject and its registered device, then call the pure ``assess``."""

from datetime import datetime

from authz_core.model import Device, Subject
from authz_core.pip.ipintel import IpIntelligence
from authz_core.pip.ports import DeviceRegistry, SubjectSource
from authz_core.risk.engine import RiskAssessment, assess
from authz_core.risk.facts import SessionFacts
from authz_core.risk.ports import RiskStateStore
from authz_core.risk.rules import RiskContext
from authz_core.risk.settings import LevelThresholds, RiskSettings


class RiskService:
    """Used by the event API (score after each event), the explanation endpoint, the simulator and, from
    Module 4, every decision. The same code path for all of them."""

    def __init__(
        self,
        store: RiskStateStore,
        subjects: SubjectSource,
        devices: DeviceRegistry,
        ips: IpIntelligence,
        *,
        settings: RiskSettings | None = None,
        thresholds: LevelThresholds | None = None,
    ) -> None:
        self.store = store
        self._subjects = subjects
        self._devices = devices
        self._ips = ips
        self._settings = settings or RiskSettings()
        self._thresholds = thresholds or LevelThresholds()

    async def context(self, user_id: str, session_id: str | None, now: datetime) -> RiskContext:
        """The inputs of ``assess``. A known session belongs to its recorded user."""
        session = await self.store.session_facts(session_id) if session_id else None
        if session is not None:
            user_id = session.user_id
        user = await self.store.user_facts(user_id)
        subject = await self._subjects.get(user_id)
        registered: frozenset[str] = frozenset()
        if session is not None and session.device_id is not None:
            device = await self._devices.get(session.device_id)
            if device is not None and device.user_id == user_id:
                registered = frozenset({device.id})
        return RiskContext(user, session, subject, registered, self._ips, now)

    async def assess(self, user_id: str, session_id: str | None, now: datetime) -> RiskAssessment:
        """Score, level, every contribution and the projection at ``now``."""
        return assess(await self.context(user_id, session_id, now), self._settings, self._thresholds)

    async def assess_session(
        self, session: SessionFacts, subject: Subject | None, session_device: Device | None, now: datetime
    ) -> RiskAssessment:
        """The decision path: the session facts, subject and the session's device were already fetched
        (through the attribute cache), so only the user's facts are read here."""
        user = await self.store.user_facts(session.user_id)
        registered: frozenset[str] = frozenset()
        if session_device is not None and session_device.user_id == session.user_id:
            registered = frozenset({session_device.id})
        context = RiskContext(user, session, subject, registered, self._ips, now)
        return assess(context, self._settings, self._thresholds)
