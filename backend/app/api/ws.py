"""WebSocket hub and /ws/alerts, /ws/stats endpoints."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.schemas.alert import Alert

router = APIRouter(tags=["websocket"])


class WebSocketHub:
    """Broadcast real-time alerts and periodic stats snapshots to local clients."""

    def __init__(self) -> None:
        self._alert_clients: set[WebSocket] = set()
        self._stats_clients: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect_alerts(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._alert_clients.add(ws)

    async def disconnect_alerts(self, ws: WebSocket) -> None:
        async with self._lock:
            self._alert_clients.discard(ws)

    async def connect_stats(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._stats_clients.add(ws)

    async def disconnect_stats(self, ws: WebSocket) -> None:
        async with self._lock:
            self._stats_clients.discard(ws)

    async def broadcast_alert(self, alert: Alert) -> None:
        """Push a serialized Alert payload to all /ws/alerts subscribers."""
        payload = alert.model_dump(mode="json")
        await self._broadcast(self._alert_clients, payload)

    async def broadcast_stats(self, payload: dict[str, Any]) -> None:
        """Push a stats/metrics payload to all /ws/stats subscribers."""
        await self._broadcast(self._stats_clients, payload)

    async def _broadcast(self, clients: set[WebSocket], payload: dict[str, Any]) -> None:
        async with self._lock:
            targets = list(clients)
        if not targets:
            return
        dead: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)
        if dead:
            async with self._lock:
                for ws in dead:
                    clients.discard(ws)


@router.websocket("/ws/alerts")
async def ws_alerts(websocket: WebSocket) -> None:
    """Stream newly emitted Alert records in real time."""
    hub: WebSocketHub = websocket.app.state.ws_hub
    await hub.connect_alerts(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        await hub.disconnect_alerts(websocket)


@router.websocket("/ws/stats")
async def ws_stats(websocket: WebSocket) -> None:
    """Push periodic stats and metrics snapshots to connected dashboard clients."""
    hub: WebSocketHub = websocket.app.state.ws_hub
    manager = websocket.app.state.session_manager
    await hub.connect_stats(websocket)
    try:
        await websocket.send_json(manager.build_ws_stats_payload())
        while True:
            try:
                await asyncio.wait_for(websocket.receive_text(), timeout=1.0)
            except asyncio.TimeoutError:
                await websocket.send_json(manager.build_ws_stats_payload())
    except WebSocketDisconnect:
        pass
    finally:
        await hub.disconnect_stats(websocket)
