"""PdpClient on real TCP sockets (no Docker): a closed port, a PDP that never answers, and PDPs that
drop connections. httpx's own timeouts and pooling are exercised here, not mocked."""

import asyncio
import json
import socket
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime

from authz_pep import Allow, Cause, PdpClient, PepContext, Unavailable

CTX = PepContext(
    "alice", "s-0123456789abcdef", "198.51.100.10", "pwd", datetime(2026, 11, 23, 8, 55, tzinfo=UTC)
)
DECISION = json.dumps(
    {
        "decision_id": "9b0c1d2e-3f40-4a5b-8c6d-7e8f9a0b1c2d",
        "decision": "ALLOW",
        "reasons": ["POLICY_PERMIT"],
        "obligations": [],
        "advice": [],
        "policy": {"result": "PERMIT", "matched": [], "release": 1},
        "ttl_seconds": 0,
    }
).encode()
CRLF = b"\r\n"
RESPONSE = b"".join(
    [
        b"HTTP/1.1 200 OK" + CRLF,
        b"Content-Type: application/json" + CRLF,
        b"Content-Length: " + str(len(DECISION)).encode() + CRLF,
        CRLF,
        DECISION,
    ]
)

Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


@asynccontextmanager
async def server(handler: Handler) -> AsyncIterator[int]:
    srv = await asyncio.start_server(handler, "127.0.0.1", 0)
    port: int = srv.sockets[0].getsockname()[1]
    try:
        yield port
    finally:
        srv.close()


async def read_request(reader: asyncio.StreamReader) -> dict[bytes, bytes]:
    """Read one request; return its headers (lowercase names)."""
    head = await reader.readuntil(CRLF + CRLF)
    headers = {}
    for line in head.split(CRLF)[1:]:
        if b":" in line:
            name, _, value = line.partition(b":")
            headers[name.strip().lower()] = value.strip()
    await reader.readexactly(int(headers[b"content-length"]))
    return headers


async def test_a_closed_port_is_unavailable_within_the_deadline() -> None:
    client = PdpClient(f"http://127.0.0.1:{free_port()}", "key-0123456789abcdef")
    started = time.perf_counter()
    result = await client.decide(CTX, "read", "document", "fin-042")
    await client.aclose()
    # A refused connection fails at once on Linux; on Windows the OS retries the connect for about 2 s,
    # so the 300 ms deadline cuts it. Either way: unavailable, within the deadline.
    assert result in (Unavailable(Cause.CONNECT), Unavailable(Cause.TIMEOUT))
    assert time.perf_counter() - started < 0.6


async def test_a_pdp_that_accepts_and_never_answers_times_out() -> None:
    async def silent(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await read_request(reader)
        await asyncio.sleep(5)
        writer.close()

    async with server(silent) as port:
        client = PdpClient(f"http://127.0.0.1:{port}", "key-0123456789abcdef")
        started = time.perf_counter()
        assert await client.decide(CTX, "read", "document", "fin-042") == Unavailable(Cause.TIMEOUT)
        assert time.perf_counter() - started < 0.6
        await client.aclose()


async def test_an_idle_connection_closed_by_the_pdp_is_replaced_by_httpx() -> None:
    """The server answers, then closes the connection without saying so (an idle timeout). httpx sees
    the closed socket when it takes the connection from the pool and opens a new one: no error, and no
    retry needed from us."""
    connections = 0

    async def answer_then_close(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal connections
        connections += 1
        await read_request(reader)
        writer.write(RESPONSE)
        await writer.drain()
        writer.close()

    async with server(answer_then_close) as port:
        client = PdpClient(f"http://127.0.0.1:{port}", "key-0123456789abcdef")
        assert isinstance(await client.decide(CTX, "read", "document", "fin-042"), Allow)
        await asyncio.sleep(0.05)
        assert isinstance(await client.decide(CTX, "read", "document", "fin-042"), Allow)
        await client.aclose()
    assert connections == 2


async def test_a_connection_dropped_before_the_answer_is_retried_once() -> None:
    """The race httpx cannot see in advance: the PDP closes the connection after reading the request
    (a restart, or an idle timeout firing at that moment): ``RemoteProtocolError``. The retry carries the
    same Idempotency-Key, so a PDP that did record the first attempt replays it."""
    keys: list[bytes] = []

    async def drop_first(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        keys.append((await read_request(reader))[b"idempotency-key"])
        if len(keys) > 1:
            writer.write(RESPONSE)
            await writer.drain()
        writer.close()

    async with server(drop_first) as port:
        client = PdpClient(f"http://127.0.0.1:{port}", "key-0123456789abcdef")
        assert isinstance(await client.decide(CTX, "read", "document", "fin-042"), Allow)
        await client.aclose()
    assert len(keys) == 2
    assert keys[0] == keys[1]
