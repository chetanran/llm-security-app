"""
API Gateway — single entry point for all LLM security demo services.

Routes:
  /health                  → gateway health
  /api/{service}/{path}    → proxy to backing service
"""
import os
import httpx
from fastapi import FastAPI, Request, Response, HTTPException
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="LLM Security Demo — Gateway", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Service registry — populated via env vars for flexibility
SERVICE_REGISTRY: dict[str, str] = {
    "prompt-injection": os.environ.get("SVC_PROMPT_INJECTION", "http://prompt-injection:8001"),
    "data-leakage": os.environ.get("SVC_DATA_LEAKAGE", "http://data-leakage:8002"),
    "output-handler": os.environ.get("SVC_OUTPUT_HANDLER", "http://output-handler:8003"),
    "system-prompt": os.environ.get("SVC_SYSTEM_PROMPT", "http://system-prompt:8004"),
}

TIMEOUT = httpx.Timeout(30.0)


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": "gateway"}


@app.api_route("/api/{service}/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def proxy(service: str, path: str, request: Request) -> Response:
    base_url = SERVICE_REGISTRY.get(service)
    if not base_url:
        raise HTTPException(status_code=404, detail=f"Unknown service: {service}")

    url = f"{base_url}/{path}"
    body = await request.body()

    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        upstream = await client.request(
            method=request.method,
            url=url,
            headers={k: v for k, v in request.headers.items() if k.lower() != "host"},
            content=body,
            params=request.query_params,
        )

    return Response(
        content=upstream.content,
        status_code=upstream.status_code,
        headers=dict(upstream.headers),
    )
