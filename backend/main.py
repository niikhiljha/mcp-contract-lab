"""FastAPI backend for MCP Contract Lab.

Shares the exact analysis engine with the Vercel serverless function
(../api/contract.py) so local and deployed behaviour never drift.

Run:  uvicorn backend.main:app --reload   (from the repo root)
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))

from fastapi import FastAPI, HTTPException  # noqa: E402
from fastapi.responses import FileResponse  # noqa: E402
from pydantic import BaseModel  # noqa: E402

import contract  # noqa: E402

app = FastAPI(title="MCP Contract Lab", version="1.0.0")
ROOT = Path(__file__).resolve().parents[1]


class Request(BaseModel):
    action: str = "analyze"
    payload: object | None = None
    old: object | None = None
    new: object | None = None
    key: str | None = None


@app.get("/api/health")
def health():
    return {"ok": True, "service": "mcp-contract-lab"}


@app.post("/api/contract")
def run(req: Request):
    try:
        return contract.handle(req.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/")
def index():
    return FileResponse(ROOT / "index.html")
