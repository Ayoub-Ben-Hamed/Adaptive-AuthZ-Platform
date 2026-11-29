"""Load the static IP table (``seed/ip-intel.json``) into a ``CidrTable``."""

from pathlib import Path

from pydantic import TypeAdapter

from authz_core.pip.ipintel import CidrTable, IpRange

_ROWS = TypeAdapter(list[IpRange])


def load_ip_table(path: Path) -> CidrTable:
    """Validate every row (strict, JSON mode) and build the lookup table. Raises on any invalid row."""
    return CidrTable(_ROWS.validate_json(path.read_bytes()))
