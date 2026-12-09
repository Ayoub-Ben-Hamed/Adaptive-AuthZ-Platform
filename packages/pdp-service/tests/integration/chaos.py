"""A TCP proxy that injects store failures for the chaos tests (Module 9, plan E7), without Toxiproxy.

Modes, switchable while connections are open:
- ``pass``: forward both ways;
- ``slow``: forward, each chunk delayed by ``delay`` seconds (a slow store);
- ``refuse``: new connections are closed at once, open ones are cut (a stopped store: connection refused
  or reset);
- ``hang``: connections are accepted and kept, nothing is forwarded (a paused store or a network
  partition: the client waits for its own timeout).
"""

import asyncio
import contextlib
from typing import Literal

Mode = Literal["pass", "slow", "refuse", "hang"]


class ChaosProxy:
    """One listener on 127.0.0.1 in front of one store."""

    def __init__(self, target_host: str, target_port: int) -> None:
        self.target = (target_host, target_port)
        self.mode: Mode = "pass"
        self.delay = 0.0
        self._server: asyncio.Server | None = None
        self._writers: set[asyncio.StreamWriter] = set()
        self._flowing = asyncio.Event()
        self._flowing.set()

    @property
    def port(self) -> int:
        """The local port to point the client at."""
        assert self._server is not None
        port: int = self._server.sockets[0].getsockname()[1]
        return port

    async def start(self) -> ChaosProxy:
        self._server = await asyncio.start_server(self._accept, "127.0.0.1", 0)
        return self

    async def stop(self) -> None:
        self.set("refuse")
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    def set(self, mode: Mode, delay: float = 0.0) -> None:
        """Switch mode; ``refuse`` also cuts every open connection."""
        self.mode, self.delay = mode, delay
        if mode == "hang":
            self._flowing.clear()
        else:
            self._flowing.set()
        if mode == "refuse":
            for writer in list(self._writers):
                writer.close()

    async def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self.mode == "refuse":
            writer.close()
            return
        try:
            up_reader, up_writer = await asyncio.open_connection(*self.target)
        except OSError:
            writer.close()
            return
        self._writers |= {writer, up_writer}
        try:
            await asyncio.gather(self._pipe(reader, up_writer), self._pipe(up_reader, writer))
        finally:
            for w in (writer, up_writer):
                self._writers.discard(w)
                w.close()

    async def _pipe(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Forward one direction; at EOF or error close the other side, or a client that closes
        politely (asyncpg sends Terminate, then waits for the server to hang up) waits forever."""
        try:
            with contextlib.suppress(ConnectionError, OSError, asyncio.IncompleteReadError):
                while data := await reader.read(65536):
                    # hang: hold the bytes, the peer sees a store that stopped answering
                    await self._flowing.wait()
                    if self.mode == "refuse":
                        return
                    if self.mode == "slow" and self.delay:
                        await asyncio.sleep(self.delay)
                    writer.write(data)
                    await writer.drain()
        finally:
            writer.close()
