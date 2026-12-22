"""NEXUS assessment brain: scope policy, deterministic plan, and evidence scoring.

This module deliberately supports exact-host allowlists and low-impact web checks only.
It never expands scope from DNS, links, redirects, robots.txt, or sitemap contents.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Check:
    key: str
    method: str
    path: str
    purpose: str
    impact: str = "low"


def normalize_host(value: str) -> str:
    value = value.strip().rstrip(".").lower()
    try:
        return value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Invalid internationalized hostname") from exc


def authorize_exact_host(host: str, allowed_hosts: set[str]) -> bool:
    """No implicit subdomain expansion; only an exact configured hostname matches."""
    normalized = normalize_host(host)
    configured = {normalize_host(item) for item in allowed_hosts}
    return normalized in configured


def assessment_plan() -> tuple[Check, ...]:
    """A fixed, bounded plan. No crawling or user-controlled path execution."""
    return (
        Check("homepage_headers", "GET", "/", "HTTP security headers and cache policy"),
        Check("login_headers", "GET", "/login", "Login response headers and cookie flags"),
        Check("security_txt", "GET", "/.well-known/security.txt", "Published vulnerability disclosure contact"),
        Check("robots_metadata", "GET", "/robots.txt", "Public crawler guidance metadata only"),
        Check("sitemap_metadata", "GET", "/sitemap.xml", "Public sitemap availability only"),
        Check("cors_preflight", "OPTIONS", "/", "CORS preflight configuration"),
    )


def score_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize deterministic observations; do not infer exploitability."""
    weights = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 0}
    confirmed = [f for f in findings if f.get("confidence") == "confirmed"]
    review = [f for f in findings if f.get("confidence") != "confirmed"]
    score = min(100, sum(weights.get(str(f.get("severity", "info")).lower(), 0) for f in findings))
    if any(str(f.get("severity", "")).lower() == "critical" for f in findings):
        rating = "critical"
    elif score >= 14:
        rating = "high"
    elif score >= 7:
        rating = "medium"
    elif score:
        rating = "low"
    else:
        rating = "no_observation"
    return {
        "risk_indicator": rating,
        "weighted_observation_score": score,
        "confirmed_count": len(confirmed),
        "needs_manual_validation_count": len(review),
        "note": "این امتیاز شاخص اولویت‌بندی مشاهدات است، نه CVSS و نه اثبات قابلیت بهره‌برداری.",
    }


def finding(
    title: str, severity: str, path: str, evidence: str, impact: str,
    confidence: str = "needs_review", category: str = "configuration",
) -> dict[str, str]:
    return {
        "id": f"NEXUS-{category.upper()}",
        "title": title,
        "severity": severity,
        "path": path,
        "evidence": evidence,
        "impact": impact,
        "confidence": confidence,
        "category": category,
        "status": "needs_manual_validation" if confidence != "confirmed" else "observed",
    }
