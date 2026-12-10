"""Locust profiles for the PDP (Module 9, plan E2). ``LOAD_PROFILE`` = hit | miss | mixed.

``LOAD_RATE`` (requests per second, all users together) paces the users with ``constant_throughput``: plan
E1 measures latency at a steady rate the PDP sustains, not at saturation. Unset: no pacing (saturation,
the capacity number).

- hit: 20 fixed requests from logged-in users, the same ``auth_time``: served by the decision cache.
- miss: a random user reading a random document of the generated PIP: a new cache key almost every time.
- mixed: 70 % reads (half hit pool, half random), 20 % expense approvals, 10 % login events.

Keys come from ``.env`` through the PDP's own settings (never printed). ``LOAD_USERS`` users are logged
in beforehand by ``login.py``. The generator's CPU is sampled and printed at the end (ADR-022: the
generator may saturate before the PDP).

Run: ``load-tests/run.sh`` (the PDP in Docker, a clean state, the checks).
"""

import os
import random
import statistics
import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

import gevent
import psutil
from locust import FastHttpUser, constant_throughput, events, task

from authz_pdp.settings import load_settings

PROFILE = os.environ.get("LOAD_PROFILE", "miss")
RATE = float(os.environ.get("LOAD_RATE", "0"))
PACE: dict[str, float] = {}
"""Per-user requests per second, set at test start from ``LOAD_RATE`` and the user count."""
USERS = int(os.environ.get("LOAD_USERS", "2000"))
DOCUMENTS = 40_000
EXPENSES = 10_000
OFFICE = "198.51.100.10"
_settings = load_settings()
PEP_KEY = (
    (_settings.pep_api_keys.get_secret_value() if _settings.pep_api_keys else "")
    .split(",")[0]
    .split(":", 1)[-1]
)
PRODUCER_KEY = _settings.event_producer_api_key.get_secret_value() if _settings.event_producer_api_key else ""
AUTH_TIME = (datetime.now(UTC) - timedelta(minutes=5)).replace(microsecond=0).isoformat()
"""One authentication time for the whole run: the request hash (cache key) includes it."""
rnd = random.Random(11)  # noqa: S311 (load generation)
HIT_POOL = [
    (f"u{i:05d}", f"doc-{rnd.randrange(DOCUMENTS):05d}") for i in rnd.sample(range(USERS), min(20, USERS))
]
CPU: list[float] = []
OUTCOMES: Counter[str] = Counter()
"""Decision and first reason of every answer: a run that measures DENY SESSION_UNKNOWN measures nothing."""


def user_id(i: int) -> str:
    return f"u{i:05d}"


def body(user: str, rtype: str, rid: str, action: str) -> dict[str, Any]:
    return {
        "subject": {"id": user},
        "resource": {"type": rtype, "id": rid},
        "action": action,
        "context": {
            "ip": OFFICE,
            "session_id": f"s-{user}",
            "device_id": f"dev-{user}",
            "acr": "pwd",
            "auth_time": AUTH_TIME,
            "channel": "web",
        },
    }


def login_event(user: str) -> dict[str, Any]:
    return {
        "event_id": str(uuid.uuid4()),
        "type": "LOGIN_SUCCESS",
        "user_id": user,
        "session_id": f"s-{user}",
        "ip": OFFICE,
        "device_id": f"dev-{user}",
        "occurred_at": (datetime.now(UTC) - timedelta(minutes=5)).isoformat(),
        "source": "load-test",
    }


@events.test_start.add_listener  # type: ignore[untyped-decorator]
def start_sampling(environment: Any, **_: Any) -> None:
    """Pacing from ``LOAD_RATE``, then a CPU sampler for this process. The users are already logged in
    (load-tests/login.py, run by run.sh)."""
    if RATE:
        PACE["per_user"] = RATE / environment.parsed_options.num_users
    process = psutil.Process()
    process.cpu_percent(None)

    def sample() -> None:
        while True:
            gevent.sleep(1)
            CPU.append(process.cpu_percent(None))

    gevent.spawn(sample)


@events.test_stop.add_listener  # type: ignore[untyped-decorator]
def report_cpu(**_: Any) -> None:
    total = sum(OUTCOMES.values()) or 1
    print("outcomes: " + ", ".join(f"{k} {100 * n / total:.1f} %" for k, n in OUTCOMES.most_common()))
    if CPU:
        print(f"generator CPU (one core = 100 %): mean {statistics.mean(CPU):.0f} %, max {max(CPU):.0f} %")


class Pep(FastHttpUser):
    """A PEP asking the PDP as fast as one virtual user can (no think time)."""

    def wait_time(self) -> float:
        """Paced to ``LOAD_RATE`` when set, else no think time."""
        if "per_user" not in PACE:
            return 0.0
        wait: float = constant_throughput(PACE["per_user"])(self)
        return wait

    def ask(self, payload: dict[str, Any], name: str) -> None:
        with self.client.post(
            "/api/v1/authorize", json=payload, headers={"X-Api-Key": PEP_KEY}, name=name, catch_response=True
        ) as response:
            if response.status_code != 200:
                OUTCOMES[f"status {response.status_code}"] += 1
                response.failure(f"status {response.status_code}")
                return
            answer = response.json()
            first = (answer.get("reasons") or [""])[0]
            OUTCOMES[f"{answer['decision']} {first}"] += 1
            if first in ("DECISION_TIMEOUT", "SESSION_UNKNOWN"):
                response.failure(first)

    def hit(self) -> None:
        user, doc = rnd.choice(HIT_POOL)
        self.ask(body(user, "document", doc, "read"), "authorize hit")

    def miss(self) -> None:
        user = user_id(rnd.randrange(USERS))
        self.ask(body(user, "document", f"doc-{rnd.randrange(DOCUMENTS):05d}", "read"), "authorize miss")

    def approve(self) -> None:
        user = user_id(rnd.randrange(USERS))
        self.ask(body(user, "expense", f"exp-{rnd.randrange(EXPENSES):05d}", "approve"), "authorize approve")

    def event(self) -> None:
        self.client.post(
            "/api/v1/events",
            json=login_event(user_id(rnd.randrange(USERS))),
            headers={"X-Api-Key": PRODUCER_KEY},
            name="event",
        )

    @task
    def one_request(self) -> None:
        if PROFILE == "hit":
            self.hit()
        elif PROFILE == "miss":
            self.miss()
        else:
            roll = rnd.random()
            if roll < 0.35:
                self.hit()
            elif roll < 0.70:
                self.miss()
            elif roll < 0.90:
                self.approve()
            else:
                self.event()
