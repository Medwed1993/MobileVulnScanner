"""WebSocket handler stub for real-time scan progress."""
from fastapi import WebSocket


async def scan_progress(websocket: WebSocket, scan_id: str) -> None:
    await websocket.accept()
    await websocket.send_json({"scan_id": scan_id, "status": "not implemented"})
    await websocket.close()
