#!/usr/bin/env python3
"""NEXUS Kali bridge: executes one fixed HTTPS header check, never arbitrary shell commands."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

API = os.getenv("NEXUS_API_URL", "https://nexus-security-ai-cqwz.onrender.com").rstrip("/")
TOKEN = os.getenv("NEXUS_AGENT_TOKEN", "").strip()
ALLOWED = {x.strip().lower().rstrip(".") for x in os.getenv("NEXUS_AGENT_ALLOWED_TARGETS", "").split(",") if x.strip()}
POLL_SECONDS = 10
MAX_RESPONSE_HEADERS = 40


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


def run_http_headers(target: str) -> dict:
    parsed = urllib.parse.urlparse(target)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme != "https" or not host or host not in ALLOWED:
        raise ValueError("Target is not an allowed HTTPS host.")
    if parsed.username or parsed.password or parsed.port not in (None, 443) or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Only the HTTPS origin is permitted.")
    req = urllib.request.Request(target, method="GET", headers={"User-Agent": "NEXUS-Kali-Agent/0.1"})
    try:
        response = OPENER.open(req, timeout=12)
    except urllib.error.HTTPError as exc:
        response = exc
    try:
        headers = dict(list(response.headers.items())[:MAX_RESPONSE_HEADERS])
        return {"status_code": response.code, "headers": headers}
    finally:
        response.close()


def main() -> None:
    if not TOKEN:
        raise SystemExit("Set NEXUS_AGENT_TOKEN before starting the agent.")
    if not ALLOWED:
        raise SystemExit("Set NEXUS_AGENT_ALLOWED_TARGETS to the exact authorized host list.")
    print("NEXUS Kali Agent connected. Ctrl+C to stop.")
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
                if job.get("tool") != "http_headers":
                    raise ValueError("Unsupported tool.")
                result = run_http_headers(job["target"])
            except Exception as exc:
                status = "failed"
                result = {"error": str(exc)}
            request_json("/api/agent/result", "POST", {
                "job_id": job["job_id"], "status": status, "result": result
            })
            print(f"Job {job['job_id'][:8]}: {status}")
        except KeyboardInterrupt:
            print("\nAgent stopped.")
            break
        except Exception as exc:
            print(f"Connection error: {exc}")
            time.sleep(20)


if __name__ == "__main__":
    main()
