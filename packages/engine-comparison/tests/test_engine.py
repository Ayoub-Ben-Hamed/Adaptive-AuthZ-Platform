"""S-8-01: the installed Cedar and the features the translation relies on; S-8-10: skipped without it."""

import pytest

from authz_compare.engine import AVAILABLE, UNAVAILABLE_REASON, CedarEngine, probe

pytestmark = pytest.mark.skipif(not AVAILABLE, reason=UNAVAILABLE_REASON)

REQUEST = {"principal": 'User::"a"', "action": 'Action::"read"', "resource": 'Document::"d"', "context": {}}
ENTITIES = [
    {"uid": {"type": "User", "id": "a"}, "attrs": {}, "parents": []},
    {"uid": {"type": "Document", "id": "d"}, "attrs": {}, "parents": []},
]


def test_s_8_01_the_features_the_translation_uses() -> None:
    assert probe() == {
        "has": True,
        "like": True,
        "decimal": True,
        "ip_isInRange": True,
        # Stabilized in Cedar language 4.7 (SDK 4.15); this wheel predates it, so ranges are joined with ||.
        "ip_isInRange_variadic": False,
        "datetime": True,
        "datetime_offset": True,
        "is_operator": True,
        "entity_equality": True,
    }


def test_determining_and_erroring_policies_are_named_by_their_id() -> None:
    engine = CedarEngine(
        '@id("broken")\npermit(principal, action, resource) when { principal.missing == 1 };\n'
        '@id("open")\npermit(principal, action, resource);\n'
        '@id("never")\nforbid(principal, action, resource) when { false };'
    )
    answer = engine.decide(REQUEST, ENTITIES)
    assert (answer.allowed, answer.determining, answer.errors) == (True, ("open",), ("broken",))
    assert engine.decide_batch([REQUEST, REQUEST], ENTITIES) == [answer, answer]
