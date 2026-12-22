"""NEXUS public API keys and OpenAI-compatible inference gateway.

The NEXUS tables live in their own PostgreSQL schema (nexus_api), separate
from the NAVA application's public-schema tables.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import uuid
from datetime import date, datetime, timezone
from typing import Any

import httpx
from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import Boolean, Date, DateTime, Integer, String, create_engine, func, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

SCHEMA = "nexus_api"
router = APIRouter(tags=["NEXUS API keys"])


def _database_url() -> str:
    value = os.getenv("DATABASE_URL", "").strip()
    if not value:
        raise RuntimeError("DATABASE_URL is not configured")
    if value.startswith("postgres://"):
        value = "postgresql://" + value[len("postgres://"):]
    if value.startswith("postgresql://"):
        value = "postgresql+psycopg://" + value[len("postgresql://"):]
    return value


class Base(DeclarativeBase):
    pass


class APIKey(Base):
    __tablename__ = "api_keys"
    __table_args__ = {"schema": SCHEMA}

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: uuid.uuid4().hex)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    prefix: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    daily_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class APIUsage(Base):
    __tablename__ = "api_usage"
    __table_args__ = {"schema": SCHEMA}

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: uuid.uuid4().hex)
    key_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    usage_date: Mapped[date] = mapped_column(Date, nullable=False, index=True)
    requests: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


_engine = None
_Session = None


def init_api_key_store() -> None:
    """Create only NEXUS-owned schema/tables; never alter NAVA tables."""
    global _engine, _Session
    _engine = create_engine(_database_url(), pool_pre_ping=True, pool_size=2, max_overflow=2)
    with _engine.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA IF NOT EXISTS "{SCHEMA}"'))
    Base.metadata.create_all(_engine)
    _Session = sessionmaker(bind=_engine, expire_on_commit=False)


def _session():
    if _Session is None:
        raise HTTPException(status_code=503, detail="NEXUS API database is not initialized")
    return _Session()


def _hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _require_admin(supplied: str | None) -> None:
    expected = os.getenv("NEXUS_API_ADMIN_KEY", "").strip()
    if not expected:
        raise HTTPException(status_code=503, detail="NEXUS_API_ADMIN_KEY must be configured before key management is enabled")
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Admin authentication failed")


class CreateKeyRequest(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    daily_limit: int = Field(default=100, ge=1, le=10000)


@router.post("/api/keys", status_code=201)
def create_api_key(payload: CreateKeyRequest, x_nexus_admin_key: str | None = Header(default=None)):
    _require_admin(x_nexus_admin_key)
    raw = "nxs_" + secrets.token_urlsafe(32)
    prefix = raw[:12]
    with _session() as db:
        item = APIKey(name=payload.name.strip(), prefix=prefix, key_hash=_hash_key(raw), daily_limit=payload.daily_limit)
        db.add(item)
        db.commit()
        return {
            "id": item.id, "name": item.name, "key": raw,
            "prefix": item.prefix, "daily_limit": item.daily_limit,
            "created_at": item.created_at.isoformat(),
            "warning": "This key is shown once. Store it securely.",
        }


@router.get("/api/keys")
def list_api_keys(x_nexus_admin_key: str | None = Header(default=None)):
    _require_admin(x_nexus_admin_key)
    today = date.today()
    with _session() as db:
        items = db.scalars(select(APIKey).order_by(APIKey.created_at.desc())).all()
        result = []
        for item in items:
            usage = db.scalar(select(APIUsage).where(APIUsage.key_id == item.id, APIUsage.usage_date == today))
            result.append({
                "id": item.id, "name": item.name, "prefix": item.prefix,
                "daily_limit": item.daily_limit, "enabled": item.enabled,
                "created_at": item.created_at.isoformat(),
                "requests_today": usage.requests if usage else 0,
                "prompt_tokens_today": usage.prompt_tokens if usage else 0,
                "completion_tokens_today": usage.completion_tokens if usage else 0,
            })
        return {"data": result}


@router.delete("/api/keys/{key_id}")
def revoke_api_key(key_id: str, x_nexus_admin_key: str | None = Header(default=None)):
    _require_admin(x_nexus_admin_key)
    with _session() as db:
        item = db.get(APIKey, key_id)
        if item is None:
            raise HTTPException(status_code=404, detail="API key not found")
        item.enabled = False
        item.revoked_at = datetime.now(timezone.utc)
        db.commit()
    return {"revoked": True, "id": key_id}


def _authenticate_api_key(authorization: str | None) -> APIKey:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Use Authorization: Bearer nxs_...")
    raw = authorization[7:].strip()
    if not raw.startswith("nxs_"):
        raise HTTPException(status_code=401, detail="Invalid API key")
    with _session() as db:
        item = db.scalar(select(APIKey).where(APIKey.key_hash == _hash_key(raw)))
        if item is None or not item.enabled:
            raise HTTPException(status_code=401, detail="Invalid or revoked API key")
        return item


class OpenAIChatRequest(BaseModel):
    model: str = Field(default="nexus-free", max_length=100)
    messages: list[dict[str, Any]] = Field(min_length=1, max_length=30)
    temperature: float = Field(default=0.3, ge=0, le=2)
    max_tokens: int | None = Field(default=None, ge=1, le=8192)
    stream: bool = False


@router.post("/v1/chat/completions")
async def openai_chat_completions(payload: OpenAIChatRequest, request: Request):
    if payload.stream:
        raise HTTPException(status_code=400, detail="Streaming is not supported yet; set stream=false")
    key = _authenticate_api_key(request.headers.get("authorization"))
    today = date.today()
    with _session() as db:
        usage = db.scalar(select(APIUsage).where(APIUsage.key_id == key.id, APIUsage.usage_date == today))
        if usage is not None and usage.requests >= key.daily_limit:
            raise HTTPException(status_code=429, detail="Daily API request quota exceeded")
        if usage is None:
            usage = APIUsage(key_id=key.id, usage_date=today, requests=0, prompt_tokens=0, completion_tokens=0)
            db.add(usage)
        usage.requests += 1
        usage.updated_at = datetime.now(timezone.utc)
        db.commit()

    from nexus.api import _chat_providers
    providers = _chat_providers()
    if not providers:
        raise HTTPException(status_code=503, detail="NEXUS model provider is not configured")
    messages = [{"role": "system", "content": "You are NEXUS, a helpful Persian-first AI assistant. For security topics, support only authorized, non-destructive assessment and responsible disclosure."}]
    for item in payload.messages:
        role = item.get("role")
        content = item.get("content")
        if role not in {"system", "user", "assistant"} or not isinstance(content, str):
            raise HTTPException(status_code=400, detail="Each message needs a supported role and string content")
        messages.append({"role": role, "content": content[:12000]})
    provider = providers[0]
    body: dict[str, Any] = {"model": provider["model"], "messages": messages, "temperature": payload.temperature, "stream": False}
    if payload.max_tokens is not None:
        body["max_tokens"] = payload.max_tokens
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(90.0, connect=15.0)) as client:
            response = await client.post(
                f'{provider["base_url"]}/chat/completions',
                headers={"Authorization": f'Bearer {provider["api_key"]}'},
                json=body,
            )
            response.raise_for_status()
            data = response.json()
    except httpx.TimeoutException as exc:
        raise HTTPException(status_code=504, detail="Upstream model timed out") from exc
    except httpx.HTTPStatusError as exc:
        raise HTTPException(status_code=502, detail=f"Upstream model returned HTTP {exc.response.status_code}") from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="Could not reach upstream model") from exc

    usage_data = data.get("usage") or {}
    prompt_tokens = max(0, int(usage_data.get("prompt_tokens") or 0))
    completion_tokens = max(0, int(usage_data.get("completion_tokens") or 0))
    with _session() as db:
        usage = db.scalar(select(APIUsage).where(APIUsage.key_id == key.id, APIUsage.usage_date == today))
        if usage is not None:
            usage.prompt_tokens += prompt_tokens
            usage.completion_tokens += completion_tokens
            usage.updated_at = datetime.now(timezone.utc)
            db.commit()
    data["model"] = data.get("model") or provider["model"]
    data.setdefault("object", "chat.completion")
    data.setdefault("id", "chatcmpl-" + uuid.uuid4().hex)
    data.setdefault("created", int(datetime.now(timezone.utc).timestamp()))
    data.setdefault("usage", {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens, "total_tokens": prompt_tokens + completion_tokens})
    return data
