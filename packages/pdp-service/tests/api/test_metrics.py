"""S-9-71: ``/metrics`` for the auditor or admin only, and the decision metrics filled by real decisions
on the harness: latency histogram by decision and cache result, decisions by first reason, the 429
counter. Also the one log line per decision, without the key or the IP."""

import base64
import json

import httpx
import pytest

from authz_pdp.adapters.kv import MemoryKv
from authz_pdp.application.caches import RateLimiter

from .harness import AUDITOR_PASSWORD, OFFICE, PEP_KEY, Pdp

AUDITOR = {"Authorization": "Basic " + base64.b64encode(f"auditor:{AUDITOR_PASSWORD}".encode()).decode()}


async def scrape(pdp: Pdp, headers: dict[str, str] | None = None) -> httpx.Response:
    transport = httpx.ASGITransport(app=pdp.app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://pdp") as client:
        return await client.get("/metrics", headers=headers or {})


def sample(text: str, name: str, **labels: str) -> float:
    """The value of one sample in Prometheus text format (0 if absent)."""
    wanted = ",".join(f'{k}="{v}"' for k, v in labels.items())
    for line in text.splitlines():
        if (
            line.startswith(name)
            and (not wanted or "{" in line)
            and all(f'{k}="{v}"' in line for k, v in labels.items())
        ):
            return float(line.rsplit(" ", 1)[1])
    return 0.0


async def test_s_9_71_metrics_need_reader_credentials() -> None:
    pdp = Pdp()
    assert (await scrape(pdp)).status_code == 401
    assert (
        await scrape(pdp, {"Authorization": "Basic " + base64.b64encode(b"auditor:wrong").decode()})
    ).status_code == 401
    ok = await scrape(pdp, AUDITOR)
    assert ok.status_code == 200
    assert ok.headers["content-type"].startswith("text/plain")


async def test_decisions_fill_the_histogram_and_the_cache_labels() -> None:
    pdp = Pdp()
    await pdp.login("alice")
    for _ in range(3):
        await pdp.ask("alice", "document", "fin-042", "read")  # a miss, then two cache hits
    await pdp.ask("alice", "document", "hr-policy-12", "read")  # G6
    text = (await scrape(pdp, AUDITOR)).text
    assert sample(text, "authz_decision_latency_seconds_count", decision="ALLOW", cache="miss") == 1
    assert sample(text, "authz_decision_latency_seconds_count", decision="ALLOW", cache="hit") == 2
    assert sample(text, "authz_decisions_total", decision="DENY", reason="GUARDRAIL_DENY", cache="miss") == 1
    assert (
        sample(text, "authz_decision_latency_seconds_bucket", decision="ALLOW", cache="hit", le="0.25") == 2
    )


async def test_a_429_is_counted() -> None:
    pdp = Pdp()
    pdp.app.state.rate_limiter = RateLimiter(MemoryKv(lambda: 0.0), 1)
    await pdp.login("alice")
    await pdp.post(pdp.body("alice", "document", "fin-042", "read"))
    refused = await pdp.post(pdp.body("alice", "document", "fin-042", "read"))
    assert refused.status_code == 429
    assert sample((await scrape(pdp, AUDITOR)).text, "authz_rate_limited_total", who="pep") == 1


def json_logs(out: str) -> list[dict[str, object]]:
    """The JSON log lines the app wrote to stdout (the production handler, not a test double)."""
    lines: list[dict[str, object]] = []
    for line in out.splitlines():
        if line.startswith("{"):
            try:
                lines.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return lines


async def test_one_log_line_per_decision_without_secrets(capfd: pytest.CaptureFixture[str]) -> None:
    pdp = Pdp()  # logging is configured here, onto the captured stdout
    await pdp.login("alice")
    answer = await pdp.ask("alice", "document", "fin-042", "read")
    out = capfd.readouterr().out
    (line,) = [entry for entry in json_logs(out) if entry.get("event") == "decision"]
    assert (line["decision_id"], line["decision"], line["cache"]) == (answer["decision_id"], "ALLOW", "miss")
    assert isinstance(line["latency_ms"], float | int)
    assert PEP_KEY not in out
    assert OFFICE not in out
