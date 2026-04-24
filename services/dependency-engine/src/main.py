"""dependency-engine stub — Dynamic Graph API."""
from fastapi import FastAPI

app = FastAPI(title="dependency-engine", version="0.1.0")


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "dependency-engine"}


@app.get("/graph")
def graph_info() -> dict:
    return {"vertices": [], "edges": [], "ti": 0}
