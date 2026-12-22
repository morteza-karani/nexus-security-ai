#!/usr/bin/env python3
"""NEXUS Kali bridge: fixed, scope-checked tools only; never runs arbitrary shell."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

from nexus_discovery import run_discovery

API = os.getenv("NEXUS_API_URL", "https://nexus-security-ai-cqwz.onrender.com").rstrip("/")
TOKEN = os.getenv("NEXUS_AGENT_TOKEN", "").strip()
ALLOWED = {x.strip().lower().rstrip(".") for x in os.getenv("NEXUS_AGENT_ALLOWED_TARGETS", "").split(",") if x.strip()}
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



def run_web_exposure_metadata(target: str) -> dict:
    """Check fixed exposure paths with HEAD only; never read response bodies."""
    parsed = urllib.parse.urlparse(target)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme != "https" or not host or host not in ALLOWED:
        raise ValueError("Target is not an allowed HTTPS host.")
    if parsed.username or parsed.password or parsed.port not in (None, 443) or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Only the HTTPS origin is permitted.")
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



def run_live_surface_assessment(target: str) -> dict:
    """Run a bounded, fixed-argument TCP/TLS/web fingerprint assessment on an allowlisted host."""
    parsed = urllib.parse.urlparse(target)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme != "https" or not host or host not in ALLOWED:
        raise ValueError("Target is not an allowed HTTPS host.")
    if parsed.username or parsed.password or parsed.port not in (None, 443) or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Only the HTTPS origin is permitted.")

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
        results.append(run_web_exposure_metadata("https://" + host + "/"))
    except Exception as exc:
        results.append({"tool": "web_exposure_metadata", "available": True, "returncode": 1, "output": str(exc)[:1000]})
    return {"target": host, "results": results, "scope": "exact allowlisted host; fixed low-rate TCP/TLS/web fingerprint checks plus HEAD-only exposure metadata checks", "note": "No exploitation, credential attempts, directory brute force, denial-of-service, response-body retrieval, redirects, or state-changing requests were run."}



def build_tool_manifest(job: dict) -> dict:
    """Create a validated manifest and a non-runnable adapter scaffold locally."""
    request = job.get("tool_request") or {}
    name = str(request.get("name", "")).strip().lower().replace(" ", "-")
    executable = str(request.get("executable", "")).strip()
    category = str(request.get("category", "other"))
    description = str(request.get("description", ""))[:500]
    if not re.fullmatch(r"[a-z][a-z0-9_.-]{1,63}", name):
        raise ValueError("Invalid tool identifier.")
    if not re.fullmatch(r"[A-Za-z0-9_.+-]{1,128}", executable):
        raise ValueError("Executable must be a simple binary name, not a command or path.")
    categories = {"recon", "web", "network", "tls", "frameworks", "password_audit", "forensics", "mobile", "analysis", "other"}
    if category not in categories:
        category = "other"
    executable_path = shutil.which(executable)
    manifest = {
        "manifest_version": 1,
        "name": name,
        "executable": executable,
        "category": category,
        "description": description,
        "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
        "output_format": "text",
        "timeout_seconds": 60,
        "max_output_bytes": 16000,
        "risk_level": "moderate",
        "requires_authorized_scope": True,
        "adapter_id": None,
        "readiness": "adapter_required" if executable_path else "requested",
        "installed": executable_path is not None,
        "executable_path": executable_path,
        "discovery_method": "PATH lookup only; binary was not launched",
    }
    root = Path.home() / ".nexus" / "tool_manifests"
    root.mkdir(parents=True, exist_ok=True)
    manifest_path = root / (name + ".json")
    scaffold_path = root / (name + "_adapter.py")
    if manifest_path.exists() or scaffold_path.exists():
        raise FileExistsError("A manifest or adapter scaffold with this name already exists; rename the request to avoid overwriting it.")
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    scaffold = '''"""Generated NEXUS adapter scaffold. Review and implement before registration."""
ADAPTER_ID = NAME_VALUE
EXECUTABLE = EXEC_VALUE
CATEGORY = CATEGORY_VALUE

def validate_input(payload):
    """Validate a typed payload; reject unknown fields."""
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    if payload:
        raise ValueError("No inputs are approved yet; define a reviewed schema first.")
    return {}

def run_adapter(payload, scope):
    """Intentionally disabled until a reviewed fixed-argument implementation exists."""
    validate_input(payload)
    raise NotImplementedError("Adapter is a scaffold only; implement, test, and register it before execution.")
'''.replace("NAME_VALUE", repr(name)).replace("EXEC_VALUE", repr(executable)).replace("CATEGORY_VALUE", repr(category))
    scaffold_path.write_text(scaffold, encoding="utf-8")
    return {
        "name": name,
        "executable": executable,
        "category": category,
        "installed": executable_path is not None,
        "executable_path": executable_path,
        "manifest_path": str(manifest_path),
        "adapter_scaffold_path": str(scaffold_path),
        "readiness": manifest["readiness"],
        "execution_enabled": False,
        "note": "Manifest and adapter scaffold created. The adapter is not executable until its typed implementation is reviewed, tested, and registered.",
    }


def main() -> None:
    if not TOKEN:
        raise SystemExit("Set NEXUS_AGENT_TOKEN before starting the agent.")
    if not ALLOWED:
        raise SystemExit("Set NEXUS_AGENT_ALLOWED_TARGETS to the exact authorized host list.")
    print("NEXUS Kali Agent connected. Ctrl+C to stop.")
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
                if tool == "tool_inventory":
                    result = discover_tools()
                elif tool == "package_inventory":
                    result = discover_packages()
                elif tool == "http_headers":
                    result = run_http_headers(job["target"])
                elif tool == "passive_recon":
                    result = run_passive_recon(job["target"])
                elif tool == "live_surface_assessment":
                    result = run_live_surface_assessment(job["target"])
                elif tool == "nexus_discovery":
                    result = run_discovery(job["target"])
                elif tool == "tool_manifest_build":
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
