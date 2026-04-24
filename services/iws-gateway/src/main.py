"""iws-gateway stub — FastAPI orchestration service."""
from fastapi import FastAPI

app = FastAPI(title="iws-gateway", version="0.1.0")


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "iws-gateway"}


@app.get("/api/v1/status")
def status() -> dict:
    return {"ready": True, "mobsf": "connected", "dependency_engine": "connected"}
