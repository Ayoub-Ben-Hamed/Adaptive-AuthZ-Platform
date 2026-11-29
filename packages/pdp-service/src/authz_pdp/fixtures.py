"""Fill and check the ``attributes`` member of the language-neutral scenario fixture.

The attributes are what ``build_attributes`` produces from the seed files, so another engine (Module 8)
can replay the fixture without our PIP. Requests and expected results are written by hand.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from authz_core.model import AuthorizationRequest
from authz_core.pip import build_attributes
from authz_core.pip.ipintel import IpIntelligence
from authz_core.policy.codec import JsonValue, encode_attributes
from authz_pdp.adapters.ipintel import load_ip_table
from authz_pdp.seed.loader import SeedData, read_seed

REPOSITORY = Path(__file__).resolve().parents[4]
FIXTURE = REPOSITORY / "tests" / "fixtures" / "policy-scenarios.json"
SEED_DIR = REPOSITORY / "packages" / "pdp-service" / "seed"


def resolve(
    seed: SeedData, ips: IpIntelligence, case: dict[str, Any], default_now: str
) -> dict[str, JsonValue]:
    """The attribute bag of one case, encoded as JSON, from the seed data and the case's request."""
    request = AuthorizationRequest.model_validate_json(json.dumps(case["request"]))
    now = datetime.fromisoformat(case.get("now", default_now))
    subject = next((s for s in seed.subjects if s.id == request.subject.id), None)
    resource = next(
        (r for r in seed.resources if r.id == request.resource.id and r.type is request.resource.type), None
    )
    device = next((d for d in seed.devices if d.id == request.context.device_id), None)
    network = ips.lookup(request.context.ip)
    return encode_attributes(build_attributes(request, subject, resource, device, now, network=network))


def regenerate(document: dict[str, Any], seed_dir: Path = SEED_DIR) -> dict[str, Any]:
    """A copy of the fixture with every ``attributes`` member recomputed."""
    seed = read_seed(seed_dir)
    ips = load_ip_table(seed_dir / "ip-intel.json")
    cases = [case | {"attributes": resolve(seed, ips, case, document["now"])} for case in document["cases"]]
    return document | {"cases": cases}


def write_fixture(seed_dir: Path = SEED_DIR, path: Path = FIXTURE) -> None:
    """Recompute the attributes in place; requests and expectations are left untouched."""
    document = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(
        json.dumps(regenerate(document, seed_dir), indent=2) + "\n", encoding="utf-8", newline="\n"
    )
