"""The in-memory active release of this instance and the reloader that keeps it in step with Postgres."""

import asyncio
from typing import Protocol

import structlog

from authz_core.policy.compiled import CompiledRelease

log = structlog.get_logger(__name__)


class ReleaseSource(Protocol):
    """What the reloader needs from the PolicyService."""

    async def generation(self) -> int | None: ...

    async def load_active(self) -> tuple[CompiledRelease, int] | None: ...


class PolicyRuntime:
    """Holds the compiled active release. Readers take one reference per evaluation, so a swap in the
    middle of a request cannot mix two releases."""

    def __init__(self) -> None:
        self._release: CompiledRelease | None = None
        self._generation: int | None = None

    @property
    def release(self) -> CompiledRelease | None:
        """The release to evaluate, or None before the first load (evaluation then fails closed)."""
        return self._release

    @property
    def generation(self) -> int | None:
        """Generation of the active pointer this release was loaded for."""
        return self._generation

    def swap(self, release: CompiledRelease, generation: int) -> bool:
        """Install ``release`` unless a newer generation is already installed (the PAP hook and the
        reloader can race; generations only move forward, also on rollback)."""
        if self._generation is not None and generation <= self._generation:
            return False
        self._release, self._generation = release, generation
        log.info("policy_release_loaded", release=release.release_no, generation=generation)
        return True

    async def refresh(self, source: ReleaseSource) -> None:
        """Load the active release if its generation changed. On any error keep the current release."""
        try:
            generation = await source.generation()
            if generation is None or generation == self._generation:
                return
            loaded = await source.load_active()
            if loaded is not None:
                self.swap(*loaded)
        except Exception as exc:  # the old release stays active; readiness shows if none ever loaded
            log.error("policy_reload_failed", error=type(exc).__name__, exc_info=exc)

    async def run(self, source: ReleaseSource, interval: float) -> None:
        """Poll forever; cancelled by the app lifespan."""
        while True:
            await self.refresh(source)
            await asyncio.sleep(interval)
