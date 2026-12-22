"""Same-origin, scope-limited dispatch endpoints for the connected Kali agent."""
from __future__ import annotations

import asyncio
import uuid
from typing import Literal
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from nexus.api import _AGENT_MAX_QUEUE, _agent_jobs, _agent_pending, _allowed_hosts
from nexus.engine import authorize_exact_host

router = APIRouter()
_dispatch_last_run: dict[str, float] = {}


class AgentDispatchRequest(BaseModel):
    target: str = Field(min_length=3, max_length=253)
    tool: Literal["tool_inventory", "passive_recon", "http_headers", "package_inventory", "live_surface_assessment", "nexus_discovery"]
    authorization_confirmed: bool


@router.post("/api/agent/dispatch")
async def dispatch_agent_job(payload: AgentDispatchRequest, request: Request) -> dict:
    if not payload.authorization_confirmed:
        raise HTTPException(status_code=403, detail="ابتدا مجوز و مالکیت هدف را تأیید کن.")

    origin = request.headers.get("origin", "")
    request_host = request.headers.get("host", "").lower()
    parsed_origin = urlparse(origin)
    if not origin or parsed_origin.scheme != "https" or parsed_origin.netloc.lower() != request_host:
        raise HTTPException(status_code=403, detail="درخواست باید از رابط اصلی NEXUS ارسال شود.")

    parsed = urlparse(payload.target if "://" in payload.target else "https://" + payload.target)
    host = (parsed.hostname or "").lower().rstrip(".")
    if (
        parsed.scheme != "https"
        or not host
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise HTTPException(status_code=400, detail="فقط دامنه HTTPS استاندارد و بدون مسیر یا اطلاعات ورود پذیرفته می‌شود.")

    try:
        in_scope = authorize_exact_host(host, _allowed_hosts())
    except ValueError:
        in_scope = False
    if not in_scope:
        raise HTTPException(status_code=403, detail="این دامنه در فهرست هدف‌های مجاز NEXUS نیست.")

    client_ip = request.client.host if request.client else "unknown"
    now = asyncio.get_running_loop().time()
    if now - _dispatch_last_run.get(client_ip, 0) < 15:
        raise HTTPException(status_code=429, detail="برای جلوگیری از اجرای پشت‌سرهم، ۱۵ ثانیه صبر کن.")
    if len(_agent_pending) >= _AGENT_MAX_QUEUE:
        raise HTTPException(status_code=429, detail="صف Agent پر است؛ بعداً دوباره تلاش کن.")

    _dispatch_last_run[client_ip] = now
    job_id = uuid.uuid4().hex
    job = {
        "job_id": job_id,
        "tool": payload.tool,
        "target": f"https://{host}/",
        "status": "queued",
    }
    _agent_jobs[job_id] = job
    _agent_pending.append(job_id)
    return {"accepted": True, "job": job}


@router.get("/api/agent/status/{job_id}")
async def agent_job_status(job_id: str) -> dict:
    # The unguessable 128-bit job ID acts as a read-only status capability.
    job = _agent_jobs.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="کار پیدا نشد یا صف سرور بازنشانی شده است.")
    return {"job": job}
