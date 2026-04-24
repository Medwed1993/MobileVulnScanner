"""Report endpoints stub — A1.3."""
from fastapi import APIRouter

router = APIRouter()


@router.get("/reports/{scan_id}")
async def get_report(scan_id: str) -> dict:
    return {"message": "not implemented"}
