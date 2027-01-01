"""Chat-triggered model-assisted requests to design safe NEXUS tools."""
from __future__ import annotations

import asyncio
import re
import uuid
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from nexus.api import _AGENT_MAX_QUEUE, _agent_jobs, _agent_pending, _chat_providers, _public_dns_check, _require_operator_session
from nexus.tool_factory import blueprint_prompt, parse_blueprint_response
 
router = APIRouter()


class BuildToolRequest(BaseModel):
    program_handle: str | None = Field(default=None, min_length=1, max_length=120)
    target: str = Field(min_length=3, max_length=253)
    request: str = Field(min_length=3, max_length=3000)
    authorization_confirmed: bool


@router.post("/api/agent/build-tool")
async def build_tool(payload: BuildToolRequest, request: Request) -> dict:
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
    if parsed.scheme != "https" or not host or parsed.username or parsed.password or parsed.port not in (None, 443) or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise HTTPException(status_code=400, detail="فقط دامنه HTTPS استاندارد پذیرفته می‌شود.")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise HTTPException(status_code=400, detail="نام دامنه معتبر نیست.") from exc
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*", host):
        raise HTTPException(status_code=400, detail="نام دامنه معتبر نیست.")
    await _public_dns_check(host)
    if payload.program_handle:
        from nexus.hackerone_api import assert_eligible_host
        await assert_eligible_host(payload.program_handle, host)
    if len(_agent_pending) >= _AGENT_MAX_QUEUE:
        raise HTTPException(status_code=429, detail="صف Agent پر است؛ بعداً دوباره تلاش کن.")

    providers = _chat_providers()
    if not providers:
        raise HTTPException(status_code=503, detail="مدل هوش مصنوعی در سرور تنظیم نشده است.")
    provider = providers[0]
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(75.0, connect=15.0)) as client:
            response = await client.post(
                f"{provider['base_url']}/chat/completions",
                headers={"Authorization": f"Bearer {provider['api_key']}"},
                json={"model": provider["model"], "messages": blueprint_prompt(payload.request),
                      "temperature": 0.1, "stream": False},
            )
            response.raise_for_status()
            data = response.json()
        content = data["choices"][0]["message"]["content"]
        blueprint = parse_blueprint_response(content)
    except (httpx.HTTPError, KeyError, IndexError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="مدل نتوانست طرح معتبر و محدود ابزار بسازد؛ دوباره تلاش کن.") from exc

    job_id = uuid.uuid4().hex
    job = {
        "job_id": job_id,
        "tool": "tool_manifest_build",
        "target": f"https://{host}/",
        "scope_host": host,
        "authorization_confirmed": True,
        "authorization_method": "hackerone_live_scope_plus_user_confirmation" if payload.program_handle else "per_request_owner_or_authorized_operator_attestation",
        "program_handle": payload.program_handle,
        "tool_request": {"blueprint": blueprint},
        "status": "queued",
    }
    _agent_jobs[job_id] = job
    _agent_pending.append(job_id)
    return {"accepted": True, "job": job, "blueprint": blueprint}
