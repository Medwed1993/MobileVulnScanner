"""APK upload route stub."""
from fastapi import APIRouter

router = APIRouter()


@router.post("/upload")
async def upload_apk() -> dict:
    return {"message": "not implemented"}
