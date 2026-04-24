"""Graph visualization data route stub."""
from fastapi import APIRouter

router = APIRouter()


@router.get("/graph/{scan_id}")
async def get_graph(scan_id: str) -> dict:
    return {"vertices": [], "edges": []}
