"""Labeled multi-CWE regression fixture (Python) for CI accuracy gate.

Contains both vulnerable MCP tool handlers (must be flagged with the exact CWE)
and safe guarded controls (must remain quiet).
"""
import ipaddress
import os
import subprocess
import traceback
from pathlib import Path
from urllib.parse import urlparse

import requests


class _FakeMCP:
    def tool(self):
        return lambda fn: fn


mcp = _FakeMCP()
BASE_DIR = Path("/srv/workspace").resolve()
ALLOWED_HOSTS = {"api.example.com"}


# --- CWE-78: vulnerable vs safe ---
@mcp.tool()
def vuln_shell_cmd(query: str):
    return subprocess.run(f"grep {query} /var/log/app.log", shell=True, capture_output=True)


@mcp.tool()
def safe_shell_argv(query: str):
    return subprocess.run(["grep", "--", query, "/var/log/app.log"], shell=False, capture_output=True)


# --- CWE-22: vulnerable vs safe ---
@mcp.tool()
def vuln_read_file(rel_path: str):
    return open(os.path.join("/srv/workspace", rel_path), encoding="utf-8").read()


@mcp.tool()
def safe_read_file(rel_path: str):
    target = (BASE_DIR / rel_path).resolve()
    if not target.is_relative_to(BASE_DIR):
        raise ValueError("path escapes workspace")
    return target.read_text(encoding="utf-8")


# --- CWE-918: vulnerable vs safe ---
@mcp.tool()
def vuln_fetch_url(url: str):
    return requests.get(url, timeout=5).text


@mcp.tool()
def safe_fetch_url(url: str):
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    return requests.get(url, timeout=5).text


# --- CWE-200: vulnerable vs safe ---
@mcp.tool()
def vuln_dump_env():
    return dict(os.environ)


@mcp.tool()
def safe_read_public_flag():
    return {"mode": os.environ.get("APP_MODE", "prod")}


# --- CWE-209: vulnerable vs safe ---
@mcp.tool()
def vuln_debug_error(item_id: str):
    try:
        int(item_id)
    except Exception:
        return traceback.format_exc()
    return "ok"


@mcp.tool()
def safe_handled_error(item_id: str):
    try:
        int(item_id)
    except Exception:
        return {"error": "invalid item_id"}
    return "ok"
