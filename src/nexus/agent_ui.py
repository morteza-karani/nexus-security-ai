"""Same-origin, scope-limited dispatch endpoints for the connected Kali agent."""
from __future__ import annotations

import asyncio
import re
import uuid
from typing import Literal
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from nexus.api import _AGENT_MAX_QUEUE, _agent_jobs, _agent_pending, _public_dns_check, _require_operator_session
from nexus.hackerone_api import assert_eligible_host
router = APIRouter()
_dispatch_last_run: dict[str, float] = {}


class AgentDispatchRequest(BaseModel):
    program_handle: str | None = Field(default=None, min_length=1, max_length=120)
    target: str = Field(min_length=3, max_length=253)
    tool: Literal["tool_inventory", "passive_recon", "http_headers", "package_inventory", "live_surface_assessment", "autonomous_assessment"]
    authorization_confirmed: bool


@router.post("/api/agent/dispatch")
async def dispatch_agent_job(payload: AgentDispatchRequest, request: Request) -> dict:
    _require_operator_session(request)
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
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise HTTPException(status_code=400, detail="نام دامنه معتبر نیست.") from exc
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*", host):
        raise HTTPException(status_code=400, detail="نام دامنه معتبر نیست.")
    await _public_dns_check(host)
    if payload.program_handle:
        await assert_eligible_host(payload.program_handle, host)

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
        "scope_host": host,
        "authorization_confirmed": True,
        "authorization_method": "hackerone_live_scope_plus_user_confirmation" if payload.program_handle else "per_request_owner_or_authorized_operator_attestation",
        "program_handle": payload.program_handle,
        "status": "queued",
    }
    _agent_jobs[job_id] = job
    _agent_pending.append(job_id)
    return {"accepted": True, "job": job}


class LabDispatchRequest(BaseModel):
    exercise: Literal["input_recorder", "trojan_sim", "all"] = "all"


@router.post("/api/agent/lab/dispatch")
async def dispatch_lab_exercise(payload: LabDispatchRequest, request: Request) -> dict:
    _require_operator_session(request)
    origin = request.headers.get("origin", "")
    request_host = request.headers.get("host", "").lower()
    parsed_origin = urlparse(origin)
    if not origin or parsed_origin.scheme != "https" or parsed_origin.netloc.lower() != request_host:
        raise HTTPException(status_code=403, detail="درخواست باید از رابط اصلی NEXUS ارسال شود.")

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
        "tool": "lab_exercise",
        "tool_request": {"exercise": payload.exercise},
        "authorization_method": "local_defensive_lab_no_external_target",
        "status": "queued",
    }
    _agent_jobs[job_id] = job
    _agent_pending.append(job_id)
    return {"accepted": True, "job": job}


@router.get("/api/agent/status/{job_id}")
async def agent_job_status(job_id: str, request: Request) -> dict:
    _require_operator_session(request)
    # The unguessable 128-bit job ID acts as a read-only status capability.
    job = _agent_jobs.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="کار پیدا نشد یا صف سرور بازنشانی شده است.")
    return {"job": job}
