"""Ports of the Policy Information Point: where the PDP looks up attributes it must not take from the PEP."""

from typing import Protocol

from authz_core.model import Device, Resource, ResourceType, Subject


class SubjectSource(Protocol):
    """Directory of subjects."""

    async def get(self, subject_id: str) -> Subject | None:
        """The subject, or None if unknown (an unknown subject gets no attributes: fail closed)."""
        ...


class ResourceSource(Protocol):
    """Catalog of protected resources."""

    async def get(self, resource_type: ResourceType, resource_id: str) -> Resource | None:
        """The resource of that type and id, or None. A type mismatch is treated as unknown."""
        ...


class DeviceRegistry(Protocol):
    """Registered devices."""

    async def get(self, device_id: str) -> Device | None:
        """The device, or None. The caller checks that it belongs to the subject."""
        ...
