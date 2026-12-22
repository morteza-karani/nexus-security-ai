#!/usr/bin/env python3
"""NEXUS Kali bridge: fixed, scope-checked tools only; never runs arbitrary shell."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
import ipaddress
import os
import re
from pathlib import Path
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request


API = os.getenv("NEXUS_API_URL", "https://nexus-security-ai-cqwz.onrender.com").rstrip("/")
TOKEN = os.getenv("NEXUS_AGENT_TOKEN", "").strip()
POLL_SECONDS = 10
MAX_RESPONSE_HEADERS = 40

# Presence-only catalog. Discovery never launches these programs.
TOOL_CATALOG = {
    "recon": ["amass", "subfinder", "assetfinder", "dnsx", "httpx", "naabu", "gau", "waybackurls", " katana", "whois", "dig", "host", "dnsrecon", "theHarvester"],
    "web": ["whatweb", "nuclei", "nikto", "sqlmap", "wpscan", "ffuf", "gobuster", "feroxbuster", "dirsearch", "katana", "dalfox", "arjun", "httpx", "zaproxy", "burpsuite"],
    "network": ["nmap", "masscan", "rustscan", "netcat", "socat", "tcpdump", "tshark", "wireshark", " ettercap"],
    "tls": ["sslscan", "testssl.sh", "sslyze", "openssl"],
    "frameworks": ["msfconsole", "msfvenom", "searchsploit", "beef-xss"],
    "password_audit": ["john", "hashcat", "hydra", "medusa", "enum4linux-ng", "smbclient"],
    "forensics": ["autopsy", "volatility3", "binwalk", "foremost", "exiftool", "yara"],
    "mobile": ["jadx", "frida", "objection", "adb", "apktool"],
    "analysis": ["ghidra", "gdb", "radare2", "rizin", "checksec", "strings", "readelf", "objdump"],
}
# Readiness is explicit: only tools mapped to a fixed adapter are runnable by NEXUS.
TOOL_ADAPTERS = {
    "dig": "passive_recon",
    "curl": "http_headers",
    "nmap": "live_surface_assessment",
    "whatweb": "live_surface_assessment",
    "sslscan": "live_surface_assessment",
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(NoRedirect)
def validate_scoped_target(target: str, scope_host: str, authorization_confirmed: bool):
    """Validate exact per-job scope; no global hard-coded target list is used."""
    if authorization_confirmed is not True:
        raise ValueError("This job has no per-request authorization confirmation.")
    parsed = urllib.parse.urlparse(target)
    host = (parsed.hostname or "").encode("idna").decode("ascii").lower().rstrip(".")
    expected = str(scope_host or "").encode("idna").decode("ascii").lower().rstrip(".")
    if parsed.scheme != "https" or not host or host != expected:
        raise ValueError("Job target does not match its exact authorized scope.")
    if parsed.username or parsed.password or parsed.port not in (None, 443) or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Only the HTTPS origin is permitted.")
    try:
        records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError("Target DNS resolution failed.") from exc
    addresses = {record[4][0] for record in records}
    if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):
        raise ValueError("Target must resolve exclusively to public IP addresses.")
    return parsed, host



def request_json(path: str, method: str = "GET", data: dict | None = None) -> dict:
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(
        API + path,
        data=body,
        method=method,
        headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"},
    )
    try:
        with OPENER.open(req, timeout=25) as response:
            raw = response.read(64 * 1024)
            return json.loads(raw or b"{}")
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"NEXUS HTTP {exc.code}") from exc


def _tool_category(name: str) -> str:
    n = name.lower()
    rules = {
        'recon': ('amass','subfinder','assetfinder','dnsx','httpx','whois','dig','host','dns','recon','enum','fierce'),
        'web': ('curl','wget','whatweb','nikto','nuclei','ffuf','gobuster','ferox','dirsearch','wpscan','sqlmap','zaproxy','burp','web','http','arachni','skipfish'),
        'network': ('nmap','masscan','rustscan','netcat','socat','tcpdump','tshark','wireshark','arp','route','ping','traceroute'),
        'tls': ('openssl','testssl','sslscan','tls','cert'),
        'forensics': ('file','strings','exiftool','binwalk','yara','volatility','foremost','autopsy','sleuth','forensic'),
        'password_audit': ('john','hashcat','hydra','crack','password','passwd','cewl','crunch'),
        'frameworks': ('msf','metasploit','searchsploit','exploit'),
        'wireless': ('aircrack','airmon','airodump','aireplay','iw','kismet','wifite','reaver'),
        'mobile': ('jadx','frida','objection','adb','drozer'),
        'analysis': ('gdb','radare','rizin','ghidra','objdump','readelf','strace','ltrace'),
    }
    for category, tokens in rules.items():
        if any(token in n for token in tokens):
            return category
    return 'system_other'

def discover_tools() -> dict:
    """Enumerate executable files on PATH only; never launches discovered programs."""
    found = {}
    scanned_dirs = set()
    for raw_dir in os.environ.get('PATH', '').split(os.pathsep):
        directory = os.path.abspath(os.path.expanduser(raw_dir.strip().strip(chr(34))))
        if not directory or directory in scanned_dirs or not os.path.isdir(directory):
            continue
        scanned_dirs.add(directory)
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    name = entry.name
                    if not name or name.startswith('.') or len(name) > 160 or name in found:
                        continue
                    try:
                        if entry.is_file(follow_symlinks=True) and os.access(entry.path, os.X_OK):
                            found[name] = entry.path
                    except OSError:
                        continue
        except OSError:
            continue
    inventory = []
    for name in sorted(found, key=str.casefold)[:2500]:
        adapter = TOOL_ADAPTERS.get(name, 'inventory_only')
        inventory.append({'name': name, 'category': _tool_category(name), 'installed': True, 'adapter': adapter, 'path': found[name][:500]})
    curated = []
    for category, names in TOOL_CATALOG.items():
        for name in names:
            curated.append({
                'name': name.strip(),
                'category': category,
                'installed': name.strip() in found,
                'adapter': TOOL_ADAPTERS.get(name.strip(), 'inventory_only'),
            })
    runnable_count = sum(1 for item in curated if item['installed'] and item['adapter'] != 'inventory_only')
    return {'inventory': inventory, 'security_tools': curated,
            'security_tool_count': len(curated), 'security_tools_installed': sum(1 for item in curated if item['installed']),
            'security_tools_with_adapters': runnable_count,
            'detected_count': len(found), 'reported_count': len(inventory),
            'truncated': len(found) > len(inventory), 'scanned_path_directories': len(scanned_dirs),
            'discovery_method': 'PATH executable enumeration plus curated security-tool catalog; no programs executed'}

def discover_packages() -> dict:
    """Read installed Debian package metadata without changing the system."""
    query = shutil.which("dpkg-query")
    if not query:
        raise RuntimeError("dpkg-query is not available on this Kali system.")
    completed = subprocess.run(
        [query, "-W", "-f=${binary:Package}\\t${Version}\\n"],
        capture_output=True, text=True, timeout=30, check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError((completed.stderr or "dpkg-query failed")[:400])
    rows = []
    for line in (completed.stdout or "").splitlines():
        parts = line.split("\t", 1)
        if len(parts) == 2 and parts[0]:
            rows.append({"name": parts[0][:160], "version": parts[1][:120]})
    rows.sort(key=lambda item: item["name"].casefold())
    return {"packages": rows[:2500], "installed_package_count": len(rows),
            "reported_count": min(len(rows), 2500), "truncated": len(rows) > 2500,
            "discovery_method": "dpkg-query read-only package metadata"}

def run_http_headers(target: str, scope_host: str, authorization_confirmed: bool) -> dict:
    parsed, host = validate_scoped_target(target, scope_host, authorization_confirmed)
    req = urllib.request.Request(target, method="GET", headers={"User-Agent": "NEXUS-Kali-Agent/0.2"})
    try:
        response = OPENER.open(req, timeout=12)
    except urllib.error.HTTPError as exc:
        response = exc
    try:
        headers = dict(list(response.headers.items())[:MAX_RESPONSE_HEADERS])
        return {"status_code": response.code, "headers": headers}
    finally:
        response.close()


def run_passive_recon(target: str, scope_host: str, authorization_confirmed: bool) -> dict:
    """Run a tiny, fixed DNS metadata query set; no scanning or arbitrary arguments."""
    parsed, host = validate_scoped_target(target, scope_host, authorization_confirmed)
    dig = shutil.which("dig")
    if not dig:
        raise RuntimeError("The dig utility is not installed on Kali.")
    records = []
    for record_type in ("A", "AAAA", "MX", "NS", "TXT"):
        try:
            completed = subprocess.run(
                [dig, "+time=3", "+tries=1", "+noall", "+answer", host, record_type],
                capture_output=True, text=True, timeout=6, check=False,
            )
            records.append({
                "record_type": record_type,
                "output": (completed.stdout or "")[:2000],
                "returncode": completed.returncode,
            })
        except subprocess.TimeoutExpired:
            records.append({"record_type": record_type, "output": "query timed out", "returncode": 124})
    return {"records": records}



def run_web_exposure_metadata(target: str, scope_host: str, authorization_confirmed: bool) -> dict:
    """Check fixed exposure paths with HEAD only; never read response bodies."""
    parsed, host = validate_scoped_target(target, scope_host, authorization_confirmed)
    paths = (
        "/.env", "/.git/HEAD", "/.DS_Store", "/backup.zip",
        "/swagger", "/swagger-ui", "/openapi.json", "/api-docs",
        "/actuator/health", "/server-status", "/phpinfo.php",
    )
    observations = []
    for path in paths:
        request = urllib.request.Request(
            "https://" + host + path, method="HEAD",
            headers={"User-Agent": "NEXUS-Safe-Exposure-Audit/1.0"},
        )
        try:
            response = OPENER.open(request, timeout=5)
        except urllib.error.HTTPError as exc:
            response = exc
        except (urllib.error.URLError, TimeoutError) as exc:
            observations.append({"path": path, "status_code": None, "note": str(exc)[:160]})
            continue
        try:
            status = int(response.code)
            selected = {}
            for key in ("content-type", "content-length", "server", "location"):
                value = response.headers.get(key)
                if value:
                    selected[key] = str(value)[:300]
            observations.append({
                "path": path, "status_code": status, "headers": selected,
                "classification": (
                    "possible_exposure_review_required" if status == 200
                    else "protected_or_present_review_required" if status in (401, 403)
                    else "redirect_not_followed" if 300 <= status < 400
                    else "not_confirmed" if status in (404, 405)
                    else "informational"
                ),
            })
        finally:
            response.close()
        time.sleep(0.25)
    return {
        "tool": "web_exposure_metadata", "available": True, "returncode": 0,
        "output": json.dumps({
            "method": "HEAD only", "response_bodies_read": False,
            "redirects_followed": False, "observations": observations,
            "interpretation": "HTTP status alone does not confirm a vulnerability; manually validate any possible exposure.",
        }, ensure_ascii=False)[:12000],
    }



def run_live_surface_assessment(target: str, scope_host: str, authorization_confirmed: bool) -> dict:
    """Run a bounded, fixed-argument TCP/TLS/web fingerprint assessment on an allowlisted host."""
    parsed, host = validate_scoped_target(target, scope_host, authorization_confirmed)

    results = []
    commands = [
        ("nmap_tcp_top100", "nmap", ["-sT", "-sV", "--version-light", "-Pn", "-n", "--top-ports", "100", "--open", "--max-retries", "1", "--host-timeout", "90s", "-oX", "-", host], 110),
        ("whatweb_fingerprint", "whatweb", ["--aggression=1", "--no-errors", "--color=never", "--log-brief=-", "https://" + host], 45),
        ("sslscan_tls", "sslscan", ["--no-colour", host + ":443"], 45),
    ]
    for name, binary, args, timeout in commands:
        executable = shutil.which(binary)
        if not executable:
            results.append({"tool": name, "available": False, "returncode": None, "output": binary + " is not installed."})
            continue
        try:
            completed = subprocess.run(
                [executable, *args], capture_output=True, text=True,
                timeout=timeout, check=False,
            )
            output = (completed.stdout or "") + (("\n" + completed.stderr) if completed.stderr else "")
            results.append({"tool": name, "available": True, "returncode": completed.returncode, "output": output[:12000]})
        except subprocess.TimeoutExpired as exc:
            partial = exc.stdout or ""
            if isinstance(partial, bytes):
                partial = partial.decode("utf-8", errors="replace")
            results.append({"tool": name, "available": True, "returncode": 124, "output": (str(partial) + "\nTimed out; partial output only.")[:12000]})
    try:
        results.append(run_web_exposure_metadata("https://" + host + "/", scope_host, authorization_confirmed))
    except Exception as exc:
        results.append({"tool": "web_exposure_metadata", "available": True, "returncode": 1, "output": str(exc)[:1000]})
    return {"target": host, "results": results, "scope": "exact allowlisted host; fixed low-rate TCP/TLS/web fingerprint checks plus HEAD-only exposure metadata checks", "note": "No exploitation, credential attempts, directory brute force, denial-of-service, response-body retrieval, redirects, or state-changing requests were run."}





def run_active_validation(target: str, scope_host: str, authorization_confirmed: bool) -> dict:
    """Perform low-impact CORS validation using only HEAD and OPTIONS on the exact authorized origin."""
    _, host = validate_scoped_target(target, scope_host, authorization_confirmed)
    origin = "https://nexus-validation.invalid"
    observations = []
    findings = []
    requests = [
        ("HEAD", "https://" + host + "/", {"Origin": origin}),
        ("OPTIONS", "https://" + host + "/", {
            "Origin": origin,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "content-type",
        }),
    ]
    for method, url, headers in requests:
        request = urllib.request.Request(url, method=method, headers={
            **headers, "User-Agent": "NEXUS-Active-Validation/1.0",
        })
        try:
            response = OPENER.open(request, timeout=7)
        except urllib.error.HTTPError as exc:
            response = exc
        except (urllib.error.URLError, TimeoutError) as exc:
            observations.append({"method": method, "status_code": None, "error": str(exc)[:160]})
            continue
        try:
            status = int(response.code)
            allow_origin = str(response.headers.get("Access-Control-Allow-Origin", "")).strip()
            allow_credentials = str(response.headers.get("Access-Control-Allow-Credentials", "")).strip().lower() == "true"
            allow_methods = str(response.headers.get("Access-Control-Allow-Methods", ""))[:200]
            allow_headers = str(response.headers.get("Access-Control-Allow-Headers", ""))[:200]
            observations.append({
                "method": method, "status_code": status,
                "allow_origin": allow_origin[:200],
                "allow_credentials": allow_credentials,
                "allow_methods": allow_methods,
                "allow_headers": allow_headers,
            })
            if status in (429, 503):
                return {
                    "classification": "rate_limited",
                    "observations": observations,
                    "security_findings": findings,
                    "network_requests_made": len(observations),
                    "stop_active_checks": True,
                    "note": f"Target returned HTTP {status}; remaining active validation was stopped.",
                }
            if allow_origin == origin and allow_credentials:
                findings.append({
                    "type": "cors_candidate",
                    "title": "Untrusted Origin reflected with credentialed CORS",
                    "severity": "medium", "confidence": "high",
                    "evidence": f"{method} returned Access-Control-Allow-Origin matching the synthetic untrusted origin and Access-Control-Allow-Credentials: true.",
                    "interpretation": "This is a strong CORS misconfiguration candidate, not proof of sensitive data exposure. Confirm with an explicitly authorized test account and a sensitive read-only endpoint.",
                    "validation_required": True,
                })
            elif allow_origin == "*":
                findings.append({
                    "type": "cors_public_origin",
                    "title": "Wildcard CORS origin observed",
                    "severity": "info", "confidence": "high",
                    "evidence": f"{method} returned Access-Control-Allow-Origin: *.",
                    "interpretation": "Wildcard CORS may be intentional for public resources and cannot be combined with credentialed browser access. Review endpoint sensitivity.",
                    "validation_required": True,
                })
        finally:
            response.close()
    return {
        "classification": "active_cors_configuration_validation",
        "observations": observations,
        "security_findings": findings,
        "network_requests_made": len(observations),
        "stop_active_checks": False,
        "note": "Only one HEAD and one OPTIONS request were attempted against the exact authorized HTTPS origin. No response bodies, credentials, state changes, or redirects were used.",
    }


def analyze_http_security_posture(header_evidence: dict) -> dict:
    """Derive conservative hardening observations from already-captured response headers."""
    if not isinstance(header_evidence, dict):
        raise ValueError("HTTP header evidence must be an object.")
    raw_headers = header_evidence.get("headers") or {}
    if not isinstance(raw_headers, dict):
        raise ValueError("HTTP headers are missing or malformed.")
    headers = {str(key).strip().lower(): str(value).strip() for key, value in raw_headers.items()}
    checks = (
        ("strict-transport-security", "HSTS", "low", "HTTPS response did not include Strict-Transport-Security."),
        ("content-security-policy", "CSP", "low", "Response did not include Content-Security-Policy."),
        ("x-content-type-options", "MIME sniffing protection", "low", "Response did not include X-Content-Type-Options."),
        ("referrer-policy", "Referrer policy", "info", "Response did not include Referrer-Policy."),
        ("permissions-policy", "Permissions policy", "info", "Response did not include Permissions-Policy."),
    )
    observations = []
    hardening_findings = []
    for header, label, severity, explanation in checks:
        present = bool(headers.get(header))
        observations.append({"control": label, "header": header, "present": present})
        if not present:
            hardening_findings.append({
                "type": "hardening_gap",
                "title": f"Missing {label} response header",
                "severity": severity,
                "confidence": "high",
                "evidence": f"HTTP status {header_evidence.get('status_code')}; header absent in captured response.",
                "interpretation": explanation + " This is a hardening observation, not proof of an exploitable vulnerability.",
                "validation_required": True,
            })
    set_cookie = headers.get("set-cookie", "")
    if set_cookie:
        cookie_parts = [part.strip().lower() for part in set_cookie.split(";")]
        cookie_flags = {
            "secure": "secure" in cookie_parts,
            "httponly": "httponly" in cookie_parts,
            "samesite": any(part.startswith("samesite=") for part in cookie_parts),
        }
        observations.append({"control": "Cookie attributes", "header": "set-cookie", "attributes": cookie_flags})
        for flag, present in cookie_flags.items():
            if not present:
                hardening_findings.append({
                    "type": "hardening_gap", "title": f"Cookie missing {flag.title()} attribute",
                    "severity": "low", "confidence": "medium",
                    "evidence": f"A Set-Cookie header was present; {flag} attribute was not visible.",
                    "interpretation": "Review cookie purpose and browser requirements before changing attributes; HttpOnly/Secure/SameSite applicability depends on the cookie.",
                    "validation_required": True,
                })
    return {
        "http_status": header_evidence.get("status_code"),
        "observations": observations,
        "hardening_findings": hardening_findings,
        "classification": "configuration_hardening_review",
        "network_requests_made": 0,
        "note": "These are conservative header-presence observations only. They are not confirmed vulnerabilities and do not assess application behavior.",
    }



def analyze_live_surface_evidence(surface_evidence: dict) -> dict:
    """Extract conservative security candidates from existing tool output; perform no network activity."""
    if not isinstance(surface_evidence, dict):
        raise ValueError("Live surface evidence must be an object.")
    results = surface_evidence.get("results") or []
    if not isinstance(results, list):
        raise ValueError("Live surface results are malformed.")
    observations = []
    security_findings = []
    for item in results[:8]:
        if not isinstance(item, dict):
            continue
        tool = str(item.get("tool", ""))[:80]
        output = str(item.get("output", ""))[:12000]
        if tool == "nmap_tcp_top100":
            for match in re.finditer(r"(?m)^\s*(\d{1,5})/tcp\s+open\s+([^\s]+)(?:\s+(.*))?$", output):
                port, service, detail = match.groups()
                observations.append({
                    "type": "exposed_service", "port": int(port),
                    "service": service[:80], "detail": (detail or "")[:160],
                })
                security_findings.append({
                    "type": "attack_surface", "title": f"TCP service exposed on port {port}",
                    "severity": "info", "confidence": "high",
                    "evidence": f"Nmap reported {port}/tcp open ({service}); {(detail or 'service fingerprint unavailable')[:180]}",
                    "interpretation": "An exposed service is attack-surface information, not proof of a vulnerability. Confirm business need, access restrictions, and patch level.",
                    "validation_required": True,
                })
        elif tool == "sslscan_tls":
            tls_patterns = (
                (r"(?i)\bTLSv?1\.0\b|\bTLS 1\.0\b", "Legacy TLS 1.0 appears supported", "medium"),
                (r"(?i)\bTLSv?1\.1\b|\bTLS 1\.1\b", "Legacy TLS 1.1 appears supported", "low"),
                (r"(?i)\bSSLv?3\b", "SSLv3 appears supported", "high"),
                (r"(?i)\bRC4\b", "RC4 cipher appears in TLS scan output", "high"),
                (r"(?i)\b3DES\b|\bDES-CBC3\b", "3DES cipher appears in TLS scan output", "medium"),
                (r"(?i)certificate.*\bexpired\b|\bexpired certificate\b", "TLS certificate may be expired", "medium"),
            )
            for pattern, title, severity in tls_patterns:
                if re.search(pattern, output):
                    security_findings.append({
                        "type": "configuration_candidate", "title": title,
                        "severity": severity, "confidence": "medium",
                        "evidence": f"Matched {pattern} in sslscan output.",
                        "interpretation": "Treat as a candidate configuration issue; confirm against the full scanner output and current client compatibility requirements.",
                        "validation_required": True,
                    })
        elif tool == "whatweb_fingerprint" and output.strip():
            observations.append({
                "type": "technology_fingerprint",
                "detail": output[:500],
            })
    return {
        "classification": "safe_surface_candidate_triage",
        "observations": observations[:30],
        "security_findings": security_findings[:30],
        "confirmed_vulnerability_count": 0,
        "network_requests_made": 0,
        "note": "Candidates are derived only from already-collected Nmap/SSLScan/WhatWeb output. They are not confirmed vulnerabilities; no exploit or additional request was performed.",
    }


def select_next_assessment_stage(stages: list[dict], pending: list[dict]) -> tuple[dict | None, str]:
    """Choose the next bounded stage from evidence and safety stop conditions."""
    if not pending:
        return None, "No pending stages remain."
    completed_by_name = {item.get("stage"): item for item in stages}
    headers = completed_by_name.get("http_headers")
    if pending[0]["stage"] == "http_security_posture":
        if not headers or headers.get("status") != "completed":
            pending.pop(0)
            return {"stage": "http_security_posture", "purpose": "Analyze captured HTTP security headers."}, "Skipped posture analysis because valid HTTP header evidence was unavailable."
    if pending[0]["stage"] == "live_surface" and headers and headers.get("status") == "completed":
        status_code = (headers.get("evidence") or {}).get("status_code")
        if status_code in (429, 503):
            pending.pop(0)
            return {"stage": "live_surface", "purpose": "Run bounded TCP/TLS/web fingerprint checks."}, f"Skipped active surface checks because the target returned HTTP {status_code}; respecting rate/service protection."
    if pending[0]["stage"] == "active_validation":
        surface = completed_by_name.get("live_surface")
        if not surface or surface.get("status") != "completed":
            pending.pop(0)
            return {"stage": "active_validation", "purpose": "Run low-impact active CORS validation."}, "Skipped active validation because live surface assessment did not complete."
        headers_evidence = (headers or {}).get("evidence") or {}
        if headers_evidence.get("status_code") in (429, 503):
            pending.pop(0)
            return {"stage": "active_validation", "purpose": "Run low-impact active CORS validation."}, "Skipped active validation because the target rate-limited or signaled service protection."
    if pending[0]["stage"] == "surface_triage":
        surface = completed_by_name.get("live_surface")
        if not surface or surface.get("status") != "completed":
            pending.pop(0)
            return {"stage": "surface_triage", "purpose": "Analyze existing live surface tool evidence."}, "Skipped surface triage because live surface evidence was unavailable."
    return pending.pop(0), "Selected the next eligible fixed-scope stage using current mission evidence."


def run_autonomous_assessment(target: str, scope_host: str, authorization_confirmed: bool) -> dict:
    """Run an evidence-driven, bounded mission on one explicitly authorized host."""
    validate_scoped_target(target, scope_host, authorization_confirmed)
    mission_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:10]
    started_at = datetime.now(timezone.utc)
    started_clock = time.monotonic()
    plan = [
        {"stage": "dns_recon", "purpose": "Collect public DNS records for the exact authorized host."},
        {"stage": "http_headers", "purpose": "Inspect HTTP response headers without submitting data."},
        {"stage": "http_security_posture", "purpose": "Derive evidence-backed HTTP hardening observations from captured headers; no extra requests."},
        {"stage": "live_surface", "purpose": "Run bounded TCP/TLS/web fingerprint checks and HEAD-only exposure metadata checks."},
        {"stage": "active_validation", "purpose": "Validate CORS response configuration using one HEAD and one OPTIONS request on the exact authorized origin."},
        {"stage": "surface_triage", "purpose": "Extract vulnerability candidates from existing tool output without additional network activity."},
    ]
    runners = {
        "dns_recon": run_passive_recon,
        "http_headers": run_http_headers,
        "live_surface": run_live_surface_assessment,
    }
    pending = [dict(item) for item in plan]
    stages = []
    decisions = []
    while pending:
        item, decision = select_next_assessment_stage(stages, pending)
        if item is None:
            break
        name = item["stage"]
        if name == "http_security_posture" and decision.startswith("Skipped"):
            stages.append({
                "stage": name, "purpose": item["purpose"], "status": "skipped",
                "duration_seconds": 0, "error": decision,
            })
            decisions.append({"after_stage": "http_headers", "decision": "skip_http_security_posture", "reason": decision})
            continue
        if name in {"live_surface", "active_validation", "surface_triage"} and decision.startswith("Skipped"):
            stages.append({
                "stage": name, "purpose": item["purpose"], "status": "skipped",
                "duration_seconds": 0, "error": decision,
            })
            decisions.append({"after_stage": "http_headers", "decision": "stop_active_checks", "reason": decision})
            continue
        stage_started = time.monotonic()
        try:
            if name == "http_security_posture":
                previous = next((stage for stage in stages if stage["stage"] == "http_headers"), None)
                evidence = analyze_http_security_posture(previous["evidence"])
            elif name == "active_validation":
                evidence = run_active_validation(target, scope_host, authorization_confirmed)
                if evidence.get("stop_active_checks"):
                    decisions.append({"after_stage": name, "decision": "stop_active_checks", "reason": evidence.get("note", "Target requested reduced activity.")})
            elif name == "surface_triage":
                previous = next((stage for stage in stages if stage["stage"] == "live_surface"), None)
                evidence = analyze_live_surface_evidence(previous["evidence"])
            else:
                evidence = runners[name](target, scope_host, authorization_confirmed)
            stages.append({
                "stage": name, "purpose": item["purpose"], "status": "completed",
                "duration_seconds": round(time.monotonic() - stage_started, 3),
                "evidence": evidence,
            })
            decisions.append({
                "after_stage": name,
                "decision": "continue_with_next_eligible_stage",
                "reason": "Stage completed; planner evaluated its evidence and safety stop conditions.",
            })
        except Exception as exc:
            stages.append({
                "stage": name, "purpose": item["purpose"], "status": "failed",
                "duration_seconds": round(time.monotonic() - stage_started, 3),
                "error": str(exc)[:500],
            })
            decisions.append({
                "after_stage": name, "decision": "continue_without_failed_stage_evidence",
                "reason": "Stage failed; dependent analysis is skipped and independent low-impact checks may continue.",
            })
    completed = sum(1 for stage in stages if stage["status"] == "completed")
    failed = sum(1 for stage in stages if stage["status"] == "failed")
    skipped = sum(1 for stage in stages if stage["status"] == "skipped")
    finished_at = datetime.now(timezone.utc)
    status = "completed" if failed == 0 and skipped == 0 else "partial"
    return {
        "mission_id": mission_id,
        "mission_status": status,
        "agent": "NEXUS-BLACK",
        "target": scope_host,
        "started_at": started_at.isoformat(),
        "finished_at": finished_at.isoformat(),
        "duration_seconds": round(time.monotonic() - started_clock, 3),
        "workflow": "NEXUS-BLACK adaptive active-validation assessment v4",
        "plan": plan,
        "stages": stages,
        "completed_stages": completed,
        "total_stages": len(plan),
        "decision_summary": (
            f"Planner completed {completed}/{len(plan)} stages; {failed} failed and {skipped} skipped. "
            "Next-stage choices were made from collected evidence and safety stop conditions."
        ),
        "next_step_decisions": decisions,
        "interpretation": "Adaptive, bounded reconnaissance and configuration triage only. This workflow does not prove all vulnerabilities or perform exploit-based validation; it does not choose public targets, attempt credentials, extract data, alter state, evade detection, or leave the exact authorized host.",
    }


def build_tool_manifest(job: dict) -> dict:
    """Validate and persist an AI-designed declarative tool blueprint; never run model code."""
    request = job.get("tool_request") or {}
    blueprint = request.get("blueprint")
    if not isinstance(blueprint, dict):
        raise ValueError("A model-generated blueprint is required.")

    allowed_ops = {"dns_records", "http_headers", "tls_certificate", "tcp_connect"}
    name = str(blueprint.get("name", "")).strip().lower()
    description = str(blueprint.get("description", "")).strip()
    category = str(blueprint.get("category", "other"))
    steps = blueprint.get("steps")
    if not re.fullmatch(r"[a-z][a-z0-9_-]{1,47}", name):
        raise ValueError("Invalid blueprint name.")
    if not description or len(description) > 500:
        raise ValueError("Invalid blueprint description.")
    if category not in {"recon", "web", "network", "tls", "analysis", "other"}:
        raise ValueError("Invalid blueprint category.")
    if not isinstance(steps, list) or not 1 <= len(steps) <= 12:
        raise ValueError("Blueprint must contain 1-12 steps.")

    clean_steps = []
    for step in steps:
        if not isinstance(step, dict) or set(step) - {"operation", "purpose", "ports"}:
            raise ValueError("Unsupported blueprint step fields.")
        operation = step.get("operation")
        if operation not in allowed_ops:
            raise ValueError("Unsupported blueprint operation.")
        clean = {"operation": operation, "purpose": str(step.get("purpose", ""))[:180]}
        if operation == "tcp_connect":
            ports = step.get("ports")
            if (not isinstance(ports, list) or not 1 <= len(ports) <= 32
                    or any(type(port) is not int or port < 1 or port > 1024 for port in ports)):
                raise ValueError("tcp_connect ports must be 1-32 integers from 1 to 1024.")
            clean["ports"] = sorted(set(ports))
        elif "ports" in step:
            raise ValueError("ports is only valid for tcp_connect.")
        clean_steps.append(clean)

    record = {
        "schema_version": 1, "name": name, "description": description,
        "category": category, "steps": clean_steps,
        "readiness": "blueprint_validated_pending_adapter",
        "execution_enabled": False,
        "safety": {
            "requires_exact_allowlisted_target": True,
            "no_generated_code": True,
            "no_shell_commands": True,
            "no_arbitrary_arguments": True,
            "human_review_required": True,
        },
    }
    root = Path.home() / ".nexus" / "tool_registry"
    root.mkdir(parents=True, exist_ok=True)
    blueprint_path = root / (name + ".json")
    if blueprint_path.exists():
        raise FileExistsError("A tool with this name already exists; choose a new name to avoid overwriting.")
    blueprint_path.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "name": name, "description": description, "category": category,
        "step_count": len(clean_steps), "blueprint_path": str(blueprint_path),
        "readiness": record["readiness"], "execution_enabled": False,
        "note": "AI blueprint validated and saved. No generated code or shell was executed; a reviewed fixed adapter and tests are still required before running.",
    }


def run_lab_exercise(exercise: str, workspace: Path | None = None) -> dict:
    """Self-contained local-only lab runner; no external module or shell is required."""
    if exercise not in {"input_recorder", "trojan_sim", "all"}:
        raise ValueError("Unsupported lab exercise.")
    root = Path(workspace) if workspace is not None else Path.home() / ".nexus" / "labs"
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    run_dir = root / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    checks, artifacts = [], []

    if exercise in {"input_recorder", "all"}:
        log_path = run_dir / "input-lab.jsonl"
        samples = [
            "NEXUS defensive lab sample: hello",
            "This is synthetic training data, not a password",
        ]
        with log_path.open("w", encoding="utf-8") as stream:
            for value in samples:
                event = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "source": "program_stdin_only",
                    "text": value,
                }
                stream.write(json.dumps(event, ensure_ascii=False) + "\n")
        rows = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
        passed = len(rows) == 2 and all(row.get("source") == "program_stdin_only" for row in rows)
        checks.append({"name": "terminal_input_recording", "passed": passed, "details": "Only two synthetic sample lines were recorded; no keyboard hooks were used."})
        artifacts.append({"kind": "jsonl_input_log", "path": str(log_path), "bytes": log_path.stat().st_size})

    if exercise in {"trojan_sim", "all"}:
        marker = run_dir / "trojan-simulation" / "test.exe"
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(
            "NEXUS DEFENSIVE LAB SIMULATION\n"
            "This is a plain-text marker, NOT a Windows executable.\n"
            "No payload was run and no system changes were made.\n",
            encoding="utf-8",
        )
        marker_text = marker.read_text(encoding="utf-8")
        passed = "NOT a Windows executable" in marker_text and "No payload was run" in marker_text
        checks.append({"name": "trojan_marker_is_inert_text", "passed": passed, "details": "A plain-text marker was created and never executed."})
        artifacts.append({"kind": "plain_text_marker", "path": str(marker), "bytes": marker.stat().st_size})

    safety = {
        "local_only": True, "global_keyboard_hooks": False, "network_access": False,
        "executable_payload": False, "persistence_or_stealth": False,
    }
    report = {
        "schema_version": 1, "run_id": run_id, "exercise": exercise,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "checks": checks, "artifacts": artifacts,
        "all_checks_passed": all(item["passed"] for item in checks), "safety": safety,
    }
    report_path = run_dir / "report.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "run_id": run_id, "exercise": exercise,
        "all_checks_passed": report["all_checks_passed"],
        "checks": checks, "artifacts": artifacts, "report_path": str(report_path),
        "summary": "All defensive lab checks passed." if report["all_checks_passed"] else "One or more lab checks failed.",
        "safety": safety,
    }


def main() -> None:
    if not TOKEN:
        raise SystemExit("Set NEXUS_AGENT_TOKEN before starting the agent.")
    print("NEXUS-BLACK ONLINE | controlled autonomous security agent")
    print("Mission policy: exact authorized host only; no exploitation, persistence, stealth, or data extraction.")
    print("Waiting for an approved mission. Ctrl+C to stop.")
    print("Tool discovery: dynamic PATH enumeration; no tool is launched.")
    while True:
        try:
            envelope = request_json("/api/agent/poll")
            job = envelope.get("job")
            if not job:
                time.sleep(POLL_SECONDS)
                continue
            result = {}
            status = "completed"
            try:
                tool = job.get("tool")
                if tool == "lab_exercise":
                    exercise = (job.get("tool_request") or {}).get("exercise", "all")
                    result = run_lab_exercise(exercise)
                elif tool == "tool_inventory":
                    result = discover_tools()
                elif tool == "package_inventory":
                    result = discover_packages()
                elif tool in {"http_headers", "passive_recon", "live_surface_assessment", "autonomous_assessment", "tool_manifest_build"}:
                    target = job.get("target", "")
                    scope_host = job.get("scope_host", "")
                    confirmed = job.get("authorization_confirmed") is True
                    validate_scoped_target(target, scope_host, confirmed)
                    if tool == "http_headers":
                        result = run_http_headers(target, scope_host, confirmed)
                    elif tool == "passive_recon":
                        result = run_passive_recon(target, scope_host, confirmed)
                    elif tool == "live_surface_assessment":
                        result = run_live_surface_assessment(target, scope_host, confirmed)
                    elif tool == "autonomous_assessment":
                        result = run_autonomous_assessment(target, scope_host, confirmed)
                    else:
                        result = build_tool_manifest(job)
                else:
                    raise ValueError("Unsupported tool.")
            except Exception as exc:
                status = "failed"
                result = {"error": str(exc)}
            request_json("/api/agent/result", "POST", {
                "job_id": job["job_id"], "status": status, "result": result
            })
            if job.get("tool") == "tool_inventory" and status == "completed":
                found = result.get("inventory", [])
                count = sum(1 for item in found if item["installed"])
                print(f"Tool inventory reported: {count}/{len(found)} tools detected.")
            else:
                print(f"Job {job['job_id'][:8]}: {status}")
        except KeyboardInterrupt:
            print("\nAgent stopped.")
            break
        except Exception as exc:
            print(f"Connection error: {exc}")
            time.sleep(20)


if __name__ == "__main__":
    main()
