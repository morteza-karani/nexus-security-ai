"""Read-only HackerOne program and structured-scope integration."""
from __future__ import annotations

import os
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/api/integrations/hackerone", tags=["HackerOne"])
BASE = "https://api.hackerone.com/v1"


def _credentials() -> tuple[str, str]:
    username = (os.getenv("HACKERONE_API_USERNAME") or os.getenv("HACKERONE_USERNAME") or "").strip()
    token = os.getenv("HACKERONE_API_TOKEN", "").strip()
    if not username or not token:
        raise HTTPException(
            status_code=503,
            detail="اتصال HackerOne تنظیم نشده است؛ HACKERONE_USERNAME و HACKERONE_API_TOKEN را در تنظیمات محرمانه سرور وارد کن.",
        )
    return username, token


async def _get_url(client: httpx.AsyncClient, url: str, auth: tuple[str, str]) -> dict:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.netloc.lower() != "api.hackerone.com":
        raise HTTPException(status_code=502, detail="لینک صفحه‌بندی خارج از API رسمی HackerOne رد شد.")
    try:
        response = await client.get(
            url, auth=auth,
            headers={"Accept": "application/json", "User-Agent": "NEXUS-Security-AI/0.8"},
        )
        response.raise_for_status()
        payload = response.json()
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        if status in (401, 403):
            raise HTTPException(status_code=502, detail="HackerOne احراز هویت یا دسترسی API را رد کرد؛ شناسه API token، مقدار token و مجوز دسترسی را بررسی کن.") from exc
        raise HTTPException(status_code=502, detail=f"دریافت اطلاعات HackerOne ناموفق بود (HTTP {status}).") from exc
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="ارتباط با HackerOne یا خواندن پاسخ ناموفق بود.") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=502, detail="ساختار پاسخ HackerOne معتبر نیست.")
    return payload


async def _get(path: str, params: dict | None = None) -> dict:
    username, token = _credentials()
    async with httpx.AsyncClient(timeout=httpx.Timeout(25, connect=10), follow_redirects=False) as client:
        try:
            request_url = str(httpx.URL(BASE + path).copy_merge_params(params or {}))
            return await _get_url(client, request_url, (username, token))
        except HTTPException:
            raise


async def _get_all(path: str, params: dict | None = None) -> list[dict]:
    """Follow HackerOne JSON:API pagination links; cap at the documented 10k scope limit."""
    username, token = _credentials()
    rows: list[dict] = []
    async with httpx.AsyncClient(timeout=httpx.Timeout(25, connect=10), follow_redirects=False) as client:
        url = str(httpx.URL(BASE + path).copy_merge_params(params or {}))
        for _ in range(100):
            payload = await _get_url(client, url, (username, token))
            data = payload.get("data") or []
            if isinstance(data, list):
                rows.extend(item for item in data if isinstance(item, dict))
            next_url = (payload.get("links") or {}).get("next")
            if not next_url or len(rows) >= 10000:
                break
            url = str(next_url)
    return rows[:10000]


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


async def assert_eligible_host(handle: str, host: str) -> dict:
    """Require an exact eligible root host from the selected program's live structured scope."""
    result = await program_scope(handle)
    if result.get("submission_state") != "open":
        raise HTTPException(status_code=403, detail="وضعیت ارسال گزارش برنامه در HackerOne باز نیست؛ اجرای ارزیابی از این مسیر متوقف شد.")
    wanted = host.lower().rstrip(".")
    for asset in result["assets"]:
        if not asset["eligible"]:
            continue
        identifier = asset["asset_identifier"]
        if "*" in identifier:
            continue
        parsed = urlparse(identifier if "://" in identifier else "https://" + identifier)
        try:
            asset_host = (parsed.hostname or "").encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            continue
        if (parsed.scheme == "https" and asset_host == wanted and not parsed.username
                and not parsed.password and parsed.port in (None, 443)
                and parsed.path in ("", "/") and not parsed.query and not parsed.fragment):
            return asset
    raise HTTPException(
        status_code=403,
        detail="این دامنه به‌صورت دقیق در دارایی‌های eligible برنامه انتخاب‌شده ثبت نشده است؛ wildcard و مسیرهای مبهم خودکار مجاز نمی‌شوند.",
    )


@router.get("/programs")
async def programs() -> dict:
    """List programs visible to the configured HackerOne API account."""
    rows = await _get_all("/hackers/programs", {"page[size]": 100})
    result = [_program(item) for item in rows if isinstance(item, dict)]
    result = [item for item in result if item["handle"]]
    return {"provider": "HackerOne", "count": len(result), "programs": result,
            "note": "فقط برنامه‌هایی نمایش داده می‌شوند که حساب API متصل اجازه مشاهده آن‌ها را دارد."}


@router.get("/programs/{handle}/scope")
async def program_scope(handle: str) -> dict:
    """Read structured scope; do not treat free-form URLs as authorization."""
    if not handle or len(handle) > 120 or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for ch in handle):
        raise HTTPException(status_code=400, detail="شناسه برنامه معتبر نیست.")
    rows = await _get_all(f"/hackers/programs/{handle}/structured_scopes", {"page[size]": 100})
    details = await _get(f"/hackers/programs/{handle}")
    program_data = details.get("data") or {}
    program_attrs = program_data.get("attributes") or {}
    exclusion_rows = await _get_all(f"/hackers/programs/{handle}/scope_exclusions", {"page[size]": 100})
    exclusions = []
    for item in exclusion_rows:
        attrs = item.get("attributes") or {}
        exclusions.append({
            "category": str(attrs.get("category") or "")[:200],
            "details": str(attrs.get("details") or "")[:2000],
        })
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
        "program_state": str(program_attrs.get("state") or ""),
        "submission_state": str(program_attrs.get("submission_state") or ""),
        "policy": str(program_attrs.get("policy") or "")[:20000],
        "ai_safe_harbor": bool(program_attrs.get("ai_safe_harbor")),
        "gold_standard_safe_harbor": bool(program_attrs.get("gold_standard_safe_harbor")),
        "scope_exclusions": exclusions,
        "count": len(assets), "assets": assets,
        "eligible_count": sum(1 for item in assets if item["eligible"]),
        "ineligible_count": sum(1 for item in assets if not item["eligible"]),
        "note": "این خروجی فقط داده Scope است. پیش از هر تست، وضعیت برنامه و محدودیت‌های policy باید دوباره بررسی شوند؛ wildcardها به‌صورت خودکار به زیردامنه‌ها گسترش داده نمی‌شوند.",
    }
