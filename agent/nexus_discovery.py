"""NEXUS Discovery Engine: bounded, non-destructive asset and service discovery.

Only exact allowlisted public hostnames are accepted. The engine performs sequential
TCP connect checks against a fixed port set, then read-only TLS and HTTP metadata
inspection. It does not execute shell commands, follow redirects, crawl, brute-force,
or send exploit payloads.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import ssl
import time
from urllib.parse import urlparse

DEFAULT_PORTS = (21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995,
                 1433, 1521, 2049, 2375, 3000, 3306, 3389, 5000, 5432,
                 5601, 5900, 6379, 8000, 8080, 8443, 9000, 9200, 27017)
PORT_NAMES = {
    21: "ftp", 22: "ssh", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    143: "imap", 443: "https", 465: "smtps", 587: "submission", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker-api",
    3000: "http-alt", 3306: "mysql", 3389: "rdp", 5000: "http-alt",
    5432: "postgresql", 5601: "kibana", 5900: "vnc", 6379: "redis",
    8000: "http-alt", 8080: "http-proxy", 8443: "https-alt", 9000: "http-alt",
    9200: "elasticsearch", 27017: "mongodb",
}
TIMEOUT = 1.0
MAX_OPEN_PORTS = 32


def _allowed_hosts() -> set[str]:
    return {h.strip().lower().rstrip(".") for h in
            os.getenv("NEXUS_AGENT_ALLOWED_TARGETS", "").split(",") if h.strip()}


def _resolve_public(host: str) -> list[str]:
    answers = sorted({item[4][0] for item in socket.getaddrinfo(
        host, None, type=socket.SOCK_STREAM
    )})
    if not answers:
        raise ValueError("Host did not resolve.")
    parsed = [ipaddress.ip_address(item) for item in answers]
    if any(not (ip.is_global and not ip.is_multicast and not ip.is_unspecified) for ip in parsed):
        raise ValueError("Private, local, reserved, or mixed public/private DNS answers are not permitted.")
    return [str(ip) for ip in parsed]


def _tls_metadata(host: str) -> dict:
    context = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=TIMEOUT) as raw:
        with context.wrap_socket(raw, server_hostname=host) as conn:
            cert = conn.getpeercert()
            return {
                "version": conn.version(),
                "cipher": conn.cipher()[0] if conn.cipher() else None,
                "certificate_subject": cert.get("subject", []),
                "certificate_issuer": cert.get("issuer", []),
                "not_after": cert.get("notAfter"),
                "hostname_validation": "passed",
            }


def _http_headers(host: str, port: int) -> dict:
    request = (f"HEAD / HTTP/1.1\r\nHost: {host}\r\n"
               "User-Agent: NEXUS-Discovery/1.0\r\nConnection: close\r\n\r\n").encode()
    secure = port in (443, 8443)
    raw = socket.create_connection((host, port), timeout=TIMEOUT)
    try:
        conn = ssl.create_default_context().wrap_socket(raw, server_hostname=host) if secure else raw
        try:
            conn.settimeout(TIMEOUT)
            conn.sendall(request)
            data = conn.recv(8192).decode("iso-8859-1", errors="replace")
        finally:
            conn.close()
    except Exception:
        if not raw._closed:
            raw.close()
        raise
    lines = data.split("\r\n")
    status = lines[0][:160] if lines else ""
    headers = {}
    for line in lines[1:]:
        if not line:
            break
        if ":" in line and len(headers) < 40:
            key, value = line.split(":", 1)
            headers[key.strip().lower()[:100]] = value.strip()[:500]
    return {"status_line": status, "headers": headers}


def run_discovery(target: str) -> dict:
    parsed = urlparse(target if "://" in target else "https://" + target)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme != "https" or not host or parsed.username or parsed.password:
        raise ValueError("Provide a hostname or HTTPS origin only.")
    if parsed.port not in (None, 443) or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Only the HTTPS origin is permitted.")
    if host not in _allowed_hosts():
        raise ValueError("Target is not an exact allowlisted hostname.")
    ips = _resolve_public(host)
    ports = []
    started = time.monotonic()
    for port in DEFAULT_PORTS:
        try:
            with socket.create_connection((host, port), timeout=TIMEOUT):
                ports.append({"port": port, "service_hint": PORT_NAMES[port], "state": "open"})
        except (OSError, TimeoutError):
            continue
        if len(ports) >= MAX_OPEN_PORTS:
            break
    tls = None
    tls_error = None
    if 443 in [p["port"] for p in ports]:
        try:
            tls = _tls_metadata(host)
        except (OSError, ssl.SSLError, ValueError) as exc:
            tls_error = str(exc)[:240]
    web = []
    for port in (80, 443, 8000, 8080, 8443, 9000):
        if port not in [p["port"] for p in ports]:
            continue
        try:
            web.append({"port": port, **_http_headers(host, port)})
        except (OSError, ssl.SSLError, TimeoutError) as exc:
            web.append({"port": port, "metadata_error": str(exc)[:160]})
    observations = []
    for item in web:
        headers = item.get("headers", {})
        if "strict-transport-security" not in headers and item["port"] in (443, 8443):
            observations.append({"id": "NEXUS-HEADER-HSTS", "severity": "low",
                                 "confidence": "needs_review", "port": item["port"],
                                 "evidence": "HSTS header was not observed on HTTPS HEAD response."})
        if "content-security-policy" not in headers and item["port"] in (443, 8443):
            observations.append({"id": "NEXUS-HEADER-CSP", "severity": "info",
                                 "confidence": "needs_review", "port": item["port"],
                                 "evidence": "CSP header was not observed on HTTPS HEAD response."})
    return {
        "engine": "NEXUS Discovery Engine",
        "engine_version": "1.0.0",
        "target": host,
        "resolved_public_ips": ips,
        "open_ports": ports,
        "tls": tls,
        "tls_error": tls_error,
        "http_metadata": web,
        "observations": observations,
        "duration_seconds": round(time.monotonic() - started, 2),
        "scope": "exact allowlisted public hostname; fixed sequential TCP connects and read-only HTTP/TLS metadata",
        "safety": {"exploit_payloads": False, "credential_attempts": False,
                   "brute_force": False, "redirects_followed": False,
                   "response_bodies_saved": False, "state_changes": False},
        "note": "Service hints are based on conventional ports, not definitive service identification. Missing headers are observations, not proof of vulnerability."
    }
