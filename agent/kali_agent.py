#!/usr/bin/env python3
"""NEXUS Kali bridge: fixed, scope-checked tools only; never runs arbitrary shell."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

API = os.getenv("NEXUS_API_URL", "https://nexus-security-ai-cqwz.onrender.com").rstrip("/")
TOKEN = os.getenv("NEXUS_AGENT_TOKEN", "").strip()
ALLOWED = {x.strip().lower().rstrip(".") for x in os.getenv("NEXUS_AGENT_ALLOWED_TARGETS", "").split(",") if x.strip()}
POLL_SECONDS = 10
MAX_RESPONSE_HEADERS = 40

# Presence-only catalog. Discovery never launches these programs.
TOOL_CATALOG = {
    "recon": ["amass", "subfinder", "assetfinder", "dnsx", "httpx", "whois", "dig", "host", "nslookup"],
    "web": ["curl", "wget", "whatweb", "nikto", "nuclei", "ffuf", "gobuster", "feroxbuster", "dirsearch", "wpscan", "sqlmap", "zaproxy", "burpsuite"],
    "network": ["nmap", "masscan", "rustscan", "nc", "netcat", "socat", "tcpdump", "tshark", "wireshark"],
    "tls": ["openssl", "testssl.sh", "sslscan"],
    "forensics": ["file", "strings", "exiftool", "binwalk", "yara", "volatility3"],
    "password_audit": ["john", "hashcat", "hydra"],
    "frameworks": ["msfconsole", "msfvenom"],
}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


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


def discover_tools() -> dict:
    """Return a bounded inventory based only on PATH lookup; do not execute tools."""
    inventory = []
    for category, names in TOOL_CATALOG.items():
        for name in names:
            inventory.append({
                "name": name,
                "category": category,
                "installed": shutil.which(name) is not None,
                "adapter": ("passive_dns" if name == "dig" else "http_headers" if name == "curl" else "inventory_only"),
            })
    return {"inventory": inventory}


def run_http_headers(target: str) -> dict:
    parsed = urllib.parse.urlparse(target)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme != "https" or not host or host not in ALLOWED:
        raise ValueError("Target is not an allowed HTTPS host.")
    if parsed.username or parsed.password or parsed.port not in (None, 443) or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Only the HTTPS origin is permitted.")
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


def run_passive_recon(target: str) -> dict:
    """Run a tiny, fixed DNS metadata query set; no scanning or arbitrary arguments."""
    parsed = urllib.parse.urlparse(target)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme != "https" or not host or host not in ALLOWED:
        raise ValueError("Target is not an allowed HTTPS host.")
    if parsed.username or parsed.password or parsed.port not in (None, 443) or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Only the HTTPS origin is permitted.")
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


def main() -> None:
    if not TOKEN:
        raise SystemExit("Set NEXUS_AGENT_TOKEN before starting the agent.")
    if not ALLOWED:
        raise SystemExit("Set NEXUS_AGENT_ALLOWED_TARGETS to the exact authorized host list.")
    print("NEXUS Kali Agent connected. Ctrl+C to stop.")
    print("Tool discovery: PATH lookup only; no tool is launched.")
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
                if tool == "tool_inventory":
                    result = discover_tools()
                elif tool == "http_headers":
                    result = run_http_headers(job["target"])
                elif tool == "passive_recon":
                    result = run_passive_recon(job["target"])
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
