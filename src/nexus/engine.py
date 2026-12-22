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


# OWASP assessment map: framework coverage is not the same as a completed test.
# Categories remain not_assessed unless this engine actually performs a relevant check.
OWASP_TOP10_2025 = [
    ("A01:2025", "Broken Access Control", "کنترل دسترسی شکسته", "authorization", "آزمون نقش‌ها و مالکیت منابع با حساب‌های آزمایشی مجاز"),
    ("A02:2025", "Security Misconfiguration", "پیکربندی امنیتی نادرست", "configuration", "بازبینی امن هدرها، TLS، CORS و مسیرهای افشای عمومی"),
    ("A03:2025", "Software Supply Chain Failures", "ضعف زنجیره تأمین نرم‌افزار", "supply_chain", "تحلیل وابستگی‌ها، نسخه‌ها، منشأ و امضای مصنوعات"),
    ("A04:2025", "Cryptographic Failures", "ضعف‌های رمزنگاری", "cryptography", "بازبینی TLS، گواهی، ذخیره‌سازی و مدیریت کلید"),
    ("A05:2025", "Injection", "تزریق", "injection", "بازبینی ایستا و آزمون ورودی‌های کنترل‌شده بدون استخراج داده"),
    ("A06:2025", "Insecure Design", "طراحی ناامن", "design", "بازبینی معماری، مرز اعتماد و مدل تهدید"),
    ("A07:2025", "Authentication Failures", "نقص احراز هویت", "authentication", "بازبینی چرخه نشست، بازیابی حساب و MFA با حساب آزمایشی"),
    ("A08:2025", "Software or Data Integrity Failures", "نقص یکپارچگی نرم‌افزار یا داده", "integrity", "بازبینی به‌روزرسانی، امضا، deserialization و یکپارچگی داده"),
    ("A09:2025", "Security Logging and Alerting Failures", "نقص ثبت رویداد و هشدار امنیتی", "logging", "بازبینی ثبت رویدادهای امنیتی و هشدارها با دسترسی مجاز"),
    ("A10:2025", "Mishandling of Exceptional Conditions", "مدیریت نادرست شرایط استثنایی", "exception", "بازبینی مدیریت خطا، fail-safe و افشای جزئیات خطا"),
]

OWASP_API_TOP10_2023 = [
    ("API1:2023", "Broken Object Level Authorization", "کنترل دسترسی سطح شیء شکسته", "api_bola", "مقایسه دسترسی دو حساب آزمایشی به اشیای متعلق به خودشان"),
    ("API2:2023", "Broken Authentication", "احراز هویت شکسته", "api_auth", "بازبینی توکن، نشست، انقضا و لغو نشست"),
    ("API3:2023", "Broken Object Property Level Authorization", "کنترل دسترسی ویژگی شیء شکسته", "api_property", "بازبینی مجوز فیلدهای حساس و mass assignment با داده آزمایشی"),
    ("API4:2023", "Unrestricted Resource Consumption", "مصرف بدون محدودیت منابع", "api_resource", "بازبینی محدودیت نرخ و سقف اندازه درخواست؛ بدون آزمون فشار"),
    ("API5:2023", "Broken Function Level Authorization", "کنترل دسترسی سطح تابع شکسته", "api_function", "مقایسه مجوز نقش‌های آزمایشی برای عملیات مجاز"),
    ("API6:2023", "Unrestricted Access to Sensitive Business Flows", "دسترسی نامحدود به جریان حساس کسب‌وکار", "api_business", "بازبینی کنترل‌های جریان کسب‌وکار با سناریوهای آزمایشی غیرتراکنشی"),
    ("API7:2023", "Server Side Request Forgery", "درخواست جعل‌شده سمت سرور", "api_ssrf", "بازبینی اعتبارسنجی مقصد و سیاست خروجی؛ بدون درخواست به شبکه داخلی"),
    ("API8:2023", "Security Misconfiguration", "پیکربندی امنیتی API نادرست", "api_config", "بازبینی CORS، TLS، هدرها و تنظیمات مستندشده"),
    ("API9:2023", "Improper Inventory Management", "مدیریت نامناسب موجودی API", "api_inventory", "مقایسه مستندات و نسخه‌های API با مسیرهای عمومی شناخته‌شده"),
    ("API10:2023", "Unsafe Consumption of APIs", "مصرف ناامن APIهای ثالث", "api_consumption", "بازبینی اعتبارسنجی پاسخ و اعتماد به سرویس‌های ثالث"),
]


def build_owasp_coverage(observations: list[dict], findings: list[dict]) -> dict:
    """Report what was actually checked; never label untested categories as passed."""
    paths = {str(item.get("path", "")) for item in observations}
    methods = {str(item.get("method", "")).upper() for item in observations}
    has_server_error = any(int(item.get("status_code") or 0) >= 500 for item in observations)
    has_cors = any("cors" in str(item.get("title", "")).lower() or "origin" in str(item.get("evidence", "")).lower() for item in findings)
    rows = []
    for code, title, fa_title, key, next_test in OWASP_TOP10_2025:
        checked = False
        basis = "در ارزیابی فعلی آزمون مرتبطی اجرا نشده است."
        if code.startswith("A02") and observations:
            checked, basis = True, "هدرهای HTTP، CORS و فراداده مسیرهای عمومی به‌صورت محدود بررسی شده‌اند."
        elif code.startswith("A04") and observations:
            checked, basis = True, "اتصال HTTPS و اعتبارسنجی TLS انجام شده؛ رمزنگاری درون برنامه بررسی نشده است."
        elif code.startswith("A07") and "/login" in paths:
            checked, basis = True, "فقط هدرها و ویژگی‌های کوکی مسیر ورود بررسی شده؛ منطق ورود آزمایش نشده است."
        elif code.startswith("A10") and has_server_error:
            checked, basis = True, "پاسخ خطای 5xx مشاهده شده؛ مسیرهای مدیریت استثنا بررسی نشده‌اند."
        rows.append({"id": code, "name": title, "name_fa": fa_title,
                     "status": "partially_assessed" if checked else "not_assessed",
                     "basis": basis, "next_safe_test": next_test})
    api_rows = []
    for code, title, fa_title, key, next_test in OWASP_API_TOP10_2023:
        checked = False
        basis = "در ارزیابی فعلی آزمون مرتبطی اجرا نشده است."
        if code.startswith("API8") and observations:
            checked, basis = True, "هدرهای HTTP و CORS به‌صورت محدود بررسی شده‌اند؛ سایر تنظیمات API بررسی نشده‌اند."
        elif code.startswith("API9") and any(path in paths for path in ("/openapi.json", "/swagger", "/swagger-ui", "/api-docs")):
            checked, basis = True, "فقط فراداده چند مسیر مستندات عمومی بررسی شده؛ موجودی کامل API تأیید نشده است."
        elif code.startswith("API2") and "/login" in paths:
            checked, basis = True, "فقط هدرها و ویژگی‌های کوکی مسیر ورود بررسی شده؛ منطق احراز هویت API بررسی نشده است."
        api_rows.append({"id": code, "name": title, "name_fa": fa_title,
                         "status": "partially_assessed" if checked else "not_assessed",
                         "basis": basis, "next_safe_test": next_test})
    all_rows = rows + api_rows
    return {
        "standards": ["OWASP Top 10:2025", "OWASP API Security Top 10:2023"],
        "summary": {
            "categories_total": len(all_rows),
            "partially_assessed": sum(1 for row in all_rows if row["status"] == "partially_assessed"),
            "not_assessed": sum(1 for row in all_rows if row["status"] == "not_assessed"),
            "confirmed_vulnerabilities": "See findings; category status is not a vulnerability verdict."
        },
        "web_application": rows,
        "api": api_rows,
        "interpretation": "هیچ دسته‌ای صرفاً به‌دلیل نبود یافته، امن یا pass اعلام نمی‌شود. آزمون‌های نیازمند حساب، کد منبع، نقش‌های متفاوت یا بازبینی طراحی تا فراهم‌شدن پیش‌نیازها not_assessed می‌مانند."
    }
