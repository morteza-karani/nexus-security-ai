""""NEXUS HTTP API and same-origin web app."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

app = FastAPI(title="NEXUS Security AI", version="0.2.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)

# Render installs the Python package into .venv/site-packages, so __file__
# points inside the virtualenv rather than the repository. The service starts
# from the repository root; resolve the frontend from the working directory.
FRONTEND = Path(os.getenv("NEXUS_FRONTEND_DIR", str(Path.cwd() / "frontend"))).resolve()
SYSTEM_PROMPT = """You are NEXUS, a Persian-first cybersecurity research assistant.
Help with defensive security, authorized bug bounty research, secure coding,
scope interpretation, vulnerability analysis, and responsible disclosure.
Never assist with credential theft, persistence, stealth, destructive activity,
data exfiltration, denial of service, or testing outside explicitly authorized scope.
Do not claim to have scanned, tested, or verified a target unless a connected tool
actually performed that action. Explain uncertainty and request written authorization
before any active security testing. Keep all findings as drafts for human review."""


class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=12000)


class ChatRequest(BaseModel):
    messages: list[ChatMessage] = Field(min_length=1, max_length=30)


@app.get("/api/health")
async def health() -> dict:
    configured = bool(
        os.getenv("NEXUS_API_BASE_URL")
        and os.getenv("NEXUS_API_KEY")
        and os.getenv("NEXUS_MODEL")
    )
    return {
        "status": "ok",
        "service": "NEXUS Security AI",
        "model_configured": configured,
        "model": os.getenv("NEXUS_MODEL") if configured else None,
    }


@app.post("/api/chat")
async def chat(request: ChatRequest) -> dict:
    base_url = os.getenv("NEXUS_API_BASE_URL", "").strip().rstrip("/")
    api_key = os.getenv("NEXUS_API_KEY", "").strip()
    model = os.getenv("NEXUS_MODEL", "").strip()
    if not (base_url and api_key and model):
        raise HTTPException(
            status_code=503,
            detail={
                "code": "model_not_configured",
                "message": "هنوز ارائه‌دهنده مدل هوش مصنوعی در تنظیمات سرور تعریف نشده است.",
            },
        )

    payload = {
        "model": model,
        "messages": [{"role": "system", "content": SYSTEM_PROMPT}]
        + [item.model_dump() for item in request.messages],
        "temperature": 0.4,
        "stream": False,
    }
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(90.0, connect=15.0)) as client:
            response = await client.post(
                f"{base_url}/chat/completions",
                headers={"Authorization": f"Bearer {api_key}"},
                json=payload,
            )
            response.raise_for_status()
            data = response.json()
        answer = data["choices"][0]["message"]["content"]
        if not isinstance(answer, str) or not answer.strip():
            raise ValueError("Provider returned an empty response")
        return {"reply": answer, "model": model}
    except httpx.TimeoutException as exc:
        raise HTTPException(status_code=504, detail="پاسخ مدل بیش از حد طول کشید؛ دوباره تلاش کن.") from exc
    except httpx.HTTPStatusError as exc:
        # Do not expose provider response bodies, which may contain sensitive details.
        raise HTTPException(
            status_code=502,
            detail=f"ارائه‌دهنده مدل خطای HTTP {exc.response.status_code} برگرداند.",
        ) from exc
    except (KeyError, IndexError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="پاسخ ارائه‌دهنده مدل قابل‌خواندن نبود.") from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="ارتباط با ارائه‌دهنده مدل برقرار نشد.") from exc


@app.get("/")
async def home():
    return FileResponse(FRONTEND / "index.html")


@app.get("/styles.css")
async def styles():
    return FileResponse(FRONTEND / "styles.css", media_type="text/css")


@app.get("/app.js")
async def javascript():
    return FileResponse(FRONTEND / "app.js", media_type="application/javascript")
