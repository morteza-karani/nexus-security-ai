"""Read-only HackerOne program and structured-scope integration."""
from __future__ import annotations

import os
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/api/integrations/hackerone", tags=["HackerOne"])
BASE = "https://api.hackerone.com/v1"


def _credentials() -> tuple[str, str]:
    username = os.getenv("HACKERONE_USERNAME", "").strip()
    token = os.getenv("HACKERONE_API_TOKEN", "").strip()
    if not username or not token:
        raise HTTPException(
            status_code=503,
            detail="اتصال HackerOne تنظیم نشده است؛ HACKERONE_USERNAME و HACKERONE_API_TOKEN را در تنظیمات محرمانه سرور وارد کن.",
        )
    return username, token


async def _get(path: str, params: dict | None = None) -> dict:
    username, token = _credentials()
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(25, connect=10), follow_redirects=False) as client:
            response = await client.get(
                BASE + path,
                params=params,
                auth=(username, token),
                headers={"Accept": "application/json", "User-Agent": "NEXUS-Security-AI/0.8"},
            )
            response.raise_for_status()
            payload = response.json()
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        if status in (401, 403):
            raise HTTPException(status_code=502, detail="HackerOne احراز هویت یا دسترسی API را رد کرد؛ نام کاربری و API token و مجوز برنامه‌ها را بررسی کن.") from exc
        raise HTTPException(status_code=502, detail=f"دریافت اطلاعات HackerOne ناموفق بود (HTTP {status}).") from exc
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="ارتباط با HackerOne یا خواندن پاسخ ناموفق بود.") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=502, detail="ساختار پاسخ HackerOne معتبر نیست.")
    return payload


def _program(item: dict) -> dict:
    attrs = item.get("attributes") or {}
    return {
        "id": str(item.get("id", "")),
        "handle": str(attrs.get("handle") or ""),
        "name": str(attrs.get("name") or attrs.get("handle") or "Unnamed program"),
        "state": str(attrs.get("state") or ""),
        "offers_bounties": bool(attrs.get("offers_bounties", False)),
        "submission_state": str(attrs.get("submission_state") or ""),
        "url": str(attrs.get("url") or ""),
    }


@router.get("/programs")
async def programs() -> dict:
    """List programs visible to the configured HackerOne API account."""
    payload = await _get("/hackers/programs", {"page[size]": 100})
    rows = payload.get("data") or []
    result = [_program(item) for item in rows if isinstance(item, dict)]
    result = [item for item in result if item["handle"]]
    return {"provider": "HackerOne", "count": len(result), "programs": result,
            "note": "فقط برنامه‌هایی نمایش داده می‌شوند که حساب API متصل اجازه مشاهده آن‌ها را دارد."}


@router.get("/programs/{handle}/scope")
async def program_scope(handle: str) -> dict:
    """Read structured scope; do not treat free-form URLs as authorization."""
    if not handle or len(handle) > 120 or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for ch in handle):
        raise HTTPException(status_code=400, detail="شناسه برنامه معتبر نیست.")
    payload = await _get(f"/hackers/programs/{handle}/structured_scopes", {"page[size]": 100})
    rows = payload.get("data") or []
    assets = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        attrs = item.get("attributes") or {}
        asset = str(attrs.get("asset_identifier") or "").strip().lower().rstrip(".")
        asset_type = str(attrs.get("asset_type") or "")
        eligible = attrs.get("eligible_for_submission")
        instruction = str(attrs.get("instruction") or "")
        if not asset:
            continue
        assets.append({
            "id": str(item.get("id", "")),
            "asset_identifier": asset,
            "asset_type": asset_type,
            "eligible_for_submission": bool(eligible),
            "eligible": bool(eligible),
            "instruction": instruction[:2000],
            "max_severity": attrs.get("max_severity"),
        })
    return {
        "provider": "HackerOne", "program_handle": handle,
        "count": len(assets), "assets": assets,
        "eligible_count": sum(1 for item in assets if item["eligible"]),
        "ineligible_count": sum(1 for item in assets if not item["eligible"]),
        "note": "این خروجی فقط داده Scope است. پیش از هر تست، وضعیت برنامه و محدودیت‌های policy باید دوباره بررسی شوند؛ wildcardها به‌صورت خودکار به زیردامنه‌ها گسترش داده نمی‌شوند.",
    }
