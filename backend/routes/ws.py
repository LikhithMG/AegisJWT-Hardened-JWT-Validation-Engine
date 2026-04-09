"""
AegisJWT — WebSocket Manager for Real-Time Threat Feed
Manages WebSocket connections and broadcasts security events.
"""
import json
from typing import List, Dict, Any
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from loguru import logger

router = APIRouter(tags=["WebSocket"])


class WebSocketManager:
    """Manages connected WebSocket clients and broadcasts events."""

    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info(f"WebSocket client connected. Total: {len(self.active_connections)}")

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
        logger.info(f"WebSocket client disconnected. Total: {len(self.active_connections)}")

    async def broadcast(self, data: Dict[str, Any]):
        """Broadcast a security event to all connected clients."""
        if not self.active_connections:
            return
        message = json.dumps(data)
        disconnected = []
        for conn in self.active_connections:
            try:
                await conn.send_text(message)
            except Exception:
                disconnected.append(conn)
        for conn in disconnected:
            self.disconnect(conn)

    @property
    def client_count(self) -> int:
        return len(self.active_connections)


# Singleton instance
ws_manager = WebSocketManager()


@router.websocket("/ws/threats")
async def websocket_threat_feed(websocket: WebSocket):
    """
    WebSocket endpoint for real-time security event feed.
    Clients receive live attack_detected, token_validated, ip_banned events.
    """
    await ws_manager.connect(websocket)
    try:
        # Send initial connection confirmation
        await websocket.send_json({
            "type": "connected",
            "message": "Connected to AegisJWT Threat Feed",
            "clients": ws_manager.client_count,
        })
        # Keep connection alive, receive pings from client
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)
