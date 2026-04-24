"""Scan orchestration route stub — A1.1, A1.2."""
from fastapi import APIRouter

router = APIRouter()


@router.post("/scan")
async def start_scan() -> dict:
    return {"message": "not implemented"}
