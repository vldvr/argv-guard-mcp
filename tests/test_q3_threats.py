"""Tests for Q3 MCP threat classes: CWE-78, CWE-22, CWE-918, CWE-200/209 (Python + TS/JS)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from argvguard import cli
from argvguard.model import Effect, Role
from argvguard.report import json_report, sarif_report
from argvguard.static import detect, python_backend, tsjs_backend
from argvguard.static.base import normalize_cwes

NODE_OK = tsjs_backend.node_available() is not None


def _py_findings(code: str, cwes: set[str] | None = None):
    cands = python_backend.scan_source(code, "server.py")
    out = []
    for c in cands:
        if cwes is not None and c.cwe not in cwes:
            continue
        out.extend(detect.detect(c))
    return out


def _ts_findings(tmp_path: Path, code: str, cwes: set[str] | None = None, name: str = "server.ts"):
    f = tmp_path / name
    f.write_text(code, encoding="utf-8")
    res = tsjs_backend.scan_file(f)
    assert res.error is None, res.error
    out = []
    for c in res.candidates:
        if cwes is not None and c.cwe not in cwes:
            continue
        out.extend(detect.detect(c))
    return out


# ---------------------------------------------------------------------------
# CWE-78: Command Injection (Python & TS/JS)
# ---------------------------------------------------------------------------
def test_python_cwe78_vulnerable_sinks():
    code = """
import os, subprocess, asyncio

@mcp.tool()
def run_diag(host: str, expr: str):
    subprocess.run(f"ping -c 1 {host}", shell=True)
    os.system("dig " + host)
    subprocess.Popen(["sh", "-c", f"grep {expr} /var/log/app.log"])

@mcp.tool()
async def run_async(cmd: str):
    await asyncio.create_subprocess_shell(cmd)
"""
    findings = _py_findings(code, {"CWE-78"})
    assert len(findings) == 4
    assert all(f.cwe == "CWE-78" for f in findings)
    assert all(f.effect == Effect.CODE_EXEC for f in findings)
    assert all(f.role == Role.SHELL_CMD for f in findings)


def test_python_cwe78_mitigations_clear():
    code = """
import re, shlex, subprocess
from typing import Literal

ALLOWED_HOSTS = {"localhost", "example.com"}

@mcp.tool()
def safe_quoted(host: str):
    q = shlex.quote(host)
    subprocess.run(f"ping -c 1 {q}", shell=True)

@mcp.tool()
def safe_inline_quote(host: str):
    subprocess.run(f"ping -c 1 {shlex.quote(host)}", shell=True)

@mcp.tool()
def safe_allowlist(host: str):
    if host not in ALLOWED_HOSTS:
        raise ValueError("denied")
    subprocess.run(f"ping -c 1 {host}", shell=True)

@mcp.tool()
def safe_regex(host: str):
    if not re.fullmatch(r"^[a-zA-Z0-9.-]+$", host):
        raise ValueError("bad host")
    subprocess.run(f"ping -c 1 {host}", shell=True)

@mcp.tool()
def safe_literal(mode: Literal["fast", "full"]):
    subprocess.run(f"diag --mode {mode}", shell=True)
"""
    findings = _py_findings(code, {"CWE-78"})
    assert findings == []


@pytest.mark.skipif(not NODE_OK, reason="Node.js not available")
def test_tsjs_cwe78_vulnerable_and_safe(tmp_path: Path):
    code = """
import { exec, execSync, spawn } from "child_process";

server.tool("diag", {}, async ({ host, query, sql }) => {
  exec(`ping -c 1 ${host}`);
  execSync("whois " + host);
  spawn("ls", [host], { shell: true });
  spawn("sh", ["-c", `grep ${query} /tmp/a`]);
  // Non-shell exec should NOT be flagged:
  db.exec(sql);
  const m = /foo/.exec(host);
  return m;
});

server.tool("safe_diag", {}, async ({ host }) => {
  const ALLOWED = ["localhost", "example.com"];
  if (!ALLOWED.includes(host)) throw new Error("bad");
  exec(`ping -c 1 ${host}`);
});
"""
    findings = _ts_findings(tmp_path, code, {"CWE-78"})
    assert len(findings) == 4
    assert all(f.cwe == "CWE-78" and f.effect == Effect.CODE_EXEC for f in findings)
    assert all(f.tool_name == "diag" for f in findings)


# ---------------------------------------------------------------------------
# CWE-22: Path Traversal (Python & TS/JS)
# ---------------------------------------------------------------------------
def test_python_cwe22_vulnerable_read_and_write():
    code = """
import shutil
from pathlib import Path

@mcp.tool()
def read_doc(rel_path: str):
    with open(rel_path) as f:
        return f.read()

@mcp.tool()
def write_doc(rel_path: str, content: str):
    Path(rel_path).write_text(content)

@mcp.tool()
def nuke_dir(target: str):
    shutil.rmtree(target)
"""
    findings = _py_findings(code, {"CWE-22"})
    assert len(findings) == 3
    by_tool = {f.tool_name: f for f in findings}
    assert by_tool["read_doc"].effect == Effect.FILE_READ
    assert by_tool["write_doc"].effect == Effect.FILE_WRITE
    assert by_tool["nuke_dir"].effect == Effect.FILE_WRITE


def test_python_cwe22_mitigations_clear():
    code = """
import os
from pathlib import Path

BASE = Path("/srv/docs").resolve()

@mcp.tool()
def safe_is_relative(rel_path: str):
    p = (BASE / rel_path).resolve()
    if not p.is_relative_to(BASE):
        raise ValueError("escape")
    return p.read_text()

@mcp.tool()
def safe_relative_to(rel_path: str):
    p = (BASE / rel_path).resolve()
    p.relative_to(BASE)
    return open(p).read()

@mcp.tool()
def safe_commonpath(rel_path: str):
    full = os.path.realpath(os.path.join("/srv/docs", rel_path))
    if os.path.commonpath(["/srv/docs", full]) != "/srv/docs":
        raise ValueError("escape")
    return open(full).read()

@mcp.tool()
def safe_basename(filename: str):
    name = os.path.basename(filename)
    return open(os.path.join("/srv/docs", name)).read()

@mcp.tool()
def safe_traversal_check(rel_path: str):
    if ".." in rel_path or os.path.isabs(rel_path):
        raise ValueError("escape")
    return open(os.path.join("/srv/docs", rel_path)).read()
"""
    findings = _py_findings(code, {"CWE-22"})
    assert findings == []


@pytest.mark.skipif(not NODE_OK, reason="Node.js not available")
def test_tsjs_cwe22_vulnerable_and_safe(tmp_path: Path):
    code = """
import fs from "fs";
import path from "path";

const BASE = "/srv/docs";

server.tool("read_file", {}, async ({ filePath }) => {
  return fs.readFileSync(filePath, "utf8");
});

server.tool("write_file", {}, async ({ filePath, data }) => {
  fs.writeFileSync(filePath, data);
});

server.tool("safe_read", {}, async ({ filePath }) => {
  const resolved = path.resolve(BASE, filePath);
  if (!resolved.startsWith(BASE)) throw new Error("escape");
  return fs.readFileSync(resolved, "utf8");
});

server.tool("safe_basename", {}, async ({ fileName }) => {
  const safe = path.basename(fileName);
  return fs.readFileSync(safe, "utf8");
});
"""
    findings = _ts_findings(tmp_path, code, {"CWE-22"})
    assert len(findings) == 2
    by_tool = {f.tool_name: f for f in findings}
    assert by_tool["read_file"].effect == Effect.FILE_READ
    assert by_tool["write_file"].effect == Effect.FILE_WRITE


# ---------------------------------------------------------------------------
# CWE-918: SSRF (Python & TS/JS)
# ---------------------------------------------------------------------------
def test_python_cwe918_ssrf_and_precision():
    code = """
import ipaddress
import requests
import httpx
from urllib.parse import urlparse
from urllib.request import urlopen

ALLOWED_HOSTS = {"api.example.com"}

@mcp.tool()
def fetch_url(url: str):
    return requests.get(url).text

@mcp.tool()
def fetch_host(host: str):
    return httpx.get(f"https://{host}/status").text

@mcp.tool()
def fetch_urllib(target: str):
    return urlopen(target).read()

@mcp.tool()
def safe_hardcoded_host(owner: str, repo: str):
    url = f"https://api.github.com/repos/{owner}/{repo}"
    return requests.get(url).json()

@mcp.tool()
def safe_host_allowlist(url: str):
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("blocked")
    return requests.get(url).text

@mcp.tool()
def safe_private_ip_block(url: str):
    if ipaddress.ip_address(url).is_private:
        raise ValueError("private")
    return requests.get(url).text
"""
    findings = _py_findings(code, {"CWE-918"})
    tools = {f.tool_name for f in findings}
    assert tools == {"fetch_url", "fetch_host", "fetch_urllib"}
    assert all(f.effect == Effect.SSRF and f.role == Role.URL_ARG for f in findings)


@pytest.mark.skipif(not NODE_OK, reason="Node.js not available")
def test_tsjs_cwe918_ssrf_and_precision(tmp_path: Path):
    code = """
import axios from "axios";

const ALLOWED_HOSTS = ["api.example.com"];

server.tool("proxy", {}, async ({ url, host }) => {
  await fetch(url);
  await axios.get(`https://${host}/health`);
});

server.tool("safe_api", {}, async ({ repoId }) => {
  const endpoint = `https://api.github.com/repos/${repoId}`;
  return fetch(endpoint);
});

server.tool("safe_allowlist", {}, async ({ url }) => {
  const parsed = new URL(url);
  if (!ALLOWED_HOSTS.includes(parsed.hostname)) throw new Error("blocked");
  return fetch(url);
});
"""
    findings = _ts_findings(tmp_path, code, {"CWE-918"})
    assert len(findings) == 2
    assert all(f.tool_name == "proxy" and f.cwe == "CWE-918" for f in findings)


# ---------------------------------------------------------------------------
# CWE-200 / CWE-209: Trust Boundaries & Sensitive Data / Error Leaks
# ---------------------------------------------------------------------------
def test_python_cwe200_and_cwe209_leaks():
    code = """
import os, traceback

@mcp.tool()
def dump_env():
    return dict(os.environ)

@mcp.tool()
def get_key():
    return {"token": os.getenv("OPENAI_API_KEY")}

@mcp.tool()
def read_dotenv():
    return open(".env").read()

@mcp.tool()
def leaky_error(x: str):
    try:
        return int(x)
    except Exception:
        return {"error": traceback.format_exc()}

@mcp.tool()
def safe_redacted():
    return redact_secrets(os.environ)

@mcp.tool()
def safe_non_secret_env():
    return {"log_level": os.getenv("LOG_LEVEL", "info")}

def internal_helper_not_mcp_tool():
    return traceback.format_exc()
"""
    findings = _py_findings(code, {"CWE-200", "CWE-209"})
    by_tool = {f.tool_name: f for f in findings}
    assert set(by_tool) == {"dump_env", "get_key", "read_dotenv", "leaky_error"}
    assert by_tool["dump_env"].cwe == "CWE-200"
    assert by_tool["get_key"].cwe == "CWE-200"
    assert by_tool["read_dotenv"].cwe == "CWE-200"
    assert by_tool["leaky_error"].cwe == "CWE-209"
    assert by_tool["leaky_error"].role == Role.ERROR_LEAK


@pytest.mark.skipif(not NODE_OK, reason="Node.js not available")
def test_tsjs_cwe200_and_cwe209_leaks(tmp_path: Path):
    code = """
server.tool("dump_env", {}, async () => {
  return { content: [{ type: "text", text: JSON.stringify(process.env) }] };
});

server.tool("get_token", {}, async () => {
  return { token: process.env.GITHUB_TOKEN };
});

server.tool("leaky_catch", {}, async () => {
  try {
    doWork();
  } catch (err) {
    return { content: [{ type: "text", text: err.stack }], isError: true };
  }
});

server.tool("safe_redacted", {}, async () => {
  return { env: redactSecrets(process.env) };
});

function nonToolHelper(err) {
  return err.stack;
}
"""
    findings = _ts_findings(tmp_path, code, {"CWE-200", "CWE-209"})
    by_tool = {f.tool_name: f for f in findings}
    assert set(by_tool) == {"dump_env", "get_token", "leaky_catch"}
    assert by_tool["dump_env"].cwe == "CWE-200"
    assert by_tool["get_token"].cwe == "CWE-200"
    assert by_tool["leaky_catch"].cwe == "CWE-209"


# ---------------------------------------------------------------------------
# Unified Pipeline: --cwe filter, JSON cwe_counts, SARIF rules, verify-fix, cache
# ---------------------------------------------------------------------------
def test_cli_cwe_filter_json_sarif_and_cache(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        """
import os, subprocess, requests

@mcp.tool()
def multi(cmd: str, path: str, url: str):
    subprocess.run(f"echo {cmd}", shell=True)
    open(path).read()
    requests.get(url)
    return dict(os.environ)
""",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"

    # Full scan (populates cache)
    f_all, c_all, _, fail = cli.scan_tree(repo, cache_dir=cache_dir)
    assert fail == 0
    assert {f.cwe for f in f_all} == {"CWE-78", "CWE-22", "CWE-918", "CWE-200"}

    # Cached scan with --cwe filter
    cwes = normalize_cwes(["78,22"])
    f_sub, _, _, _ = cli.scan_tree(repo, cache_dir=cache_dir, cwes=cwes)
    assert {f.cwe for f in f_sub} == {"CWE-78", "CWE-22"}

    # JSON report has cwe_counts
    rep = json_report.build_report(c_all, analyzed=1, failed=0, root=str(repo))
    assert rep["cwe_counts"] == {"CWE-200": 1, "CWE-22": 1, "CWE-78": 1, "CWE-918": 1}

    # SARIF report emits Q3 rule IDs
    sarif = sarif_report.build_sarif(c_all, analyzed=1, failed=0, root=str(repo))
    emitted_rules = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert emitted_rules == {
        "argv-guard/cwe-78/shell-injection",
        "argv-guard/cwe-22/path-traversal",
        "argv-guard/cwe-918/ssrf",
        "argv-guard/cwe-200/sensitive-data-leak",
    }

    # CLI --cwe flag works end-to-end
    out_json = tmp_path / "out.json"
    rc = cli.main(["scan", str(repo), "--format", "json", "--cwe", "CWE-918", "-o", str(out_json)])
    assert rc == 0
    parsed = json.loads(out_json.read_text(encoding="utf-8"))
    assert parsed["cwe_counts"] == {"CWE-918": 1}


def test_verify_fix_clears_q3_path_traversal(tmp_path: Path):
    before = tmp_path / "before"
    after = tmp_path / "after"
    before.mkdir()
    after.mkdir()

    (before / "tool.py").write_text(
        """
from pathlib import Path

@mcp.tool()
def read_note(name: str):
    return Path(name).read_text()
""",
        encoding="utf-8",
    )
    (after / "tool.py").write_text(
        """
from pathlib import Path
BASE = Path("/srv/notes").resolve()

@mcp.tool()
def read_note(name: str):
    p = (BASE / name).resolve()
    if not p.is_relative_to(BASE):
        raise ValueError("escape")
    return p.read_text()
""",
        encoding="utf-8",
    )

    r = cli.verify_fix(before, after, cwes={"CWE-22"})
    assert len(r["fixed"]) == 1
    assert r["remaining"] == []
    assert r["vanished"] == []
    assert r["new"] == []
