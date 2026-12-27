"""WebSocket fan-out. In-process by default; through Redis Pub/Sub when REDIS_URL is set.

Sockets only carry notifications. The database is the source of truth, so a client that reconnects
refetches over REST and never depends on a message it missed.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from fastapi import WebSocket

from app.core.cache import get_redis

log = logging.getLogger("tripwire.realtime")
CHANNEL = "tripwire:events"


class Hub:
    def __init__(self) -> None:
        self._clients: dict[WebSocket, tuple[str, asyncio.Queue]] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._listener: asyncio.Task | None = None

    @property
    def connections(self) -> int:
        return len(self._clients)

    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        if get_redis():
            self._listener = asyncio.create_task(self._listen())

    async def stop(self) -> None:
        if self._listener:
            self._listener.cancel()
        self._loop = None

    def register(self, socket: WebSocket, workspace_id: str) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=200)
        self._clients[socket] = (workspace_id, queue)
        return queue

    def unregister(self, socket: WebSocket) -> None:
        self._clients.pop(socket, None)

    def _deliver(self, workspace_id: str, message: dict[str, Any]) -> None:
        for client_workspace, queue in list(self._clients.values()):
            if client_workspace == workspace_id:
                if queue.full():  # a slow client loses old notifications, never blocks the others
                    queue.get_nowait()
                queue.put_nowait(message)

    def publish(self, workspace_id: str, message: dict[str, Any]) -> None:
        """Safe to call from worker threads. Never raises: a notification must not break a run."""
        redis = get_redis()
        if redis and self._listener:
            try:
                redis.publish(CHANNEL, json.dumps({"w": workspace_id, "m": message}, default=str))
                return
            except Exception as exc:
                log.warning("redis publish failed, delivering locally: %s", type(exc).__name__)
        if self._loop and not self._loop.is_closed():
            self._loop.call_soon_threadsafe(self._deliver, workspace_id, message)

    async def _listen(self) -> None:
        from redis import asyncio as aioredis

        from app.core.config import get_settings

        while True:
            try:
                client = aioredis.from_url(get_settings().redis_url)
                async with client.pubsub() as pubsub:
                    await pubsub.subscribe(CHANNEL)
                    async for item in pubsub.listen():
                        if item["type"] == "message":
                            data = json.loads(item["data"])
                            self._deliver(data["w"], data["m"])
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("redis subscription lost: %s", type(exc).__name__)
                await asyncio.sleep(3)


hub = Hub()
