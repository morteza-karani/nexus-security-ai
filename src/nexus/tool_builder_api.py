"""Chat-triggered requests to prepare a Kali tool adapter manifest."""
from __future__ import annotations

import asyncio
import re
import secrets
import uuid
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from nexus.api import _AGENT_MAX_QUEUE, _agent_jobs, _agent_pending, _allowed_hosts
from nexus.engine import authorize_exact_host

router = APIRouter()
_NAME = re.compile(r"^[A-Za-z0-9_.+-]{1,80}$")
_CATEGORIES = {"recon", "web", "network", "tls", "frameworks", "password_audit", "forensics", "mobile", "analysis", "other"}


class BuildToolRequest(BaseModel):
    target: str = Field(min_length=3, max_length=253)
    name: str = Field(min_length=1, max_length=80)
    executable: str = Field(min_length=1, max_length=128)
    category: str = "other"
    description: str = Field(default="", max_length=500)
    authorization_confirmed: bool


@router.post("/api/agent/build-tool")
async def build_tool(payload: BuildToolRequest, request: Request) -> dict:
    if not payload.authorization_confirmed:
        raise HTTPException(status_code=403, detail="ابتدا مجوز و مالکیت هدف را تأیید کن.")
    origin = request.headers.get("origin", "")
    request_host = request.headers.get("host", "").lower()
    parsed_origin = urlparse(origin)
    if not origin or parsed_origin.scheme != "https" or parsed_origin.netloc.lower() != request_host:
        raise HTTPException(status_code=403, detail="درخواست باید از رابط اصلی NEXUS ارسال شود.")
    parsed = urlparse(payload.target if "://" in payload.target else "https://" + payload.target)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme != "https" or not host or parsed.username or parsed.password or parsed.port not in (None, 443) or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise HTTPException(status_code=400, detail="فقط دامنه HTTPS استاندارد پذیرفته می‌شود.")
    try:
        in_scope = authorize_exact_host(host, _allowed_hosts())
    except ValueError:
        in_scope = False
    if not in_scope:
        raise HTTPException(status_code=403, detail="هدف خارج از فهرست مجاز NEXUS است.")
    if not _NAME.fullmatch(payload.name) or not _NAME.fullmatch(payload.executable):
        raise HTTPException(status_code=400, detail="نام ابزار باید فقط شامل حروف، عدد، نقطه، خط تیره یا زیرخط باشد.")
    category = payload.category if payload.category in _CATEGORIES else "other"
    if len(_agent_pending) >= _AGENT_MAX_QUEUE:
        raise HTTPException(status_code=429, detail="صف Agent پر است؛ بعداً دوباره تلاش کن.")
    job_id = uuid.uuid4().hex
    job = {
        "job_id": job_id,
        "tool": "tool_manifest_build",
        "target": f"https://{host}/",
        "tool_request": {
            "name": payload.name.lower(),
            "executable": payload.executable,
            "category": category,
            "description": payload.description[:500],
        },
        "status": "queued",
    }
    _agent_jobs[job_id] = job
    _agent_pending.append(job_id)
    return {"accepted": True, "job": job}
