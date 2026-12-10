"""Log the load users in before a run (Module 9, plan E2): one LOGIN_SUCCESS per user through the event API,
20 at a time, so the run's clock measures decisions, not setup. Exit 1 if any login fails.

Run: ``uv run python load-tests/login.py http://127.0.0.1:8090 [USERS=2000]`` (load-tests/run.sh does it).
"""

import asyncio
import json
import sys

import httpx
from locustfile import PRODUCER_KEY, login_event, user_id

PARALLEL = 20


async def main(host: str, users: int) -> int:
    """Every user logged in, or the first failure printed."""
    gate = asyncio.Semaphore(PARALLEL)
    failures: list[str] = []
    async with httpx.AsyncClient(base_url=host, timeout=10) as client:

        async def one(i: int) -> None:
            async with gate:
                response = await client.post(
                    "/api/v1/events",
                    content=json.dumps(login_event(user_id(i))),
                    headers={"X-Api-Key": PRODUCER_KEY, "Content-Type": "application/json"},
                )
            if response.status_code >= 400:
                failures.append(f"{user_id(i)}: {response.status_code} {response.text[:200]}")

        await asyncio.gather(*(one(i) for i in range(users)))
    if failures:
        print(f"{len(failures)} logins failed, first: {failures[0]}", file=sys.stderr)
        return 1
    print(f"{users} users logged in")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 2000)))
