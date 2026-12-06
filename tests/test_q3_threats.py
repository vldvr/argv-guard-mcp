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


# ---------------------------------------------------------------------------
# Q3.5 Triage Precision Regressions (real-world corpus FP patterns)
# ---------------------------------------------------------------------------
def test_python_q35_precision_regressions():
    code = """
import hashlib, os, re, subprocess, urllib.request
from pathlib import Path

BASE_API = "https://api.example.com"

@mcp.tool()
def safe_hash_path(name: str):
    digest = hashlib.sha256(name.encode("utf-8")).hexdigest()
    meta = Path("/var/cache") / digest / "meta.json"
    return meta.read_text()

@mcp.tool()
def safe_path_stem(file_path: str):
    p = Path(file_path).resolve()
    out_dir = Path("/tmp/out") / f"{p.stem}_frames"
    out_dir.mkdir(parents=True, exist_ok=True)
    return list(out_dir.glob("*.png"))

@mcp.tool()
def safe_trash_regex(trash_id: str):
    if not re.fullmatch(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{6}", trash_id or ""):
        return {"error": "bad id"}
    return open(os.path.join("/tmp/trash", trash_id)).read()

@mcp.tool()
def unsafe_dot_regex_for_path(name: str):
    # Allows '.' so '..' passes! Must still be flagged for CWE-22.
    if not re.fullmatch(r"^[a-zA-Z0-9.-]+$", name):
        return {"error": "bad"}
    return open(os.path.join("/tmp/data", name)).read()

@mcp.tool()
def safe_int_param(frame: int | None = None):
    cam = f"/tmp/frame_{frame}.png"
    os.remove(cam)

@mcp.tool()
def safe_const_base_url(endpoint: str):
    import aiohttp
    session = aiohttp.ClientSession()
    return session.get(f"{BASE_API}/{endpoint}")

@mcp.tool()
def single_ssrf_not_duplicated(url: str):
    req = urllib.request.Request(url)
    return urllib.request.urlopen(req).read()

@mcp.tool()
def safe_subprocess_env_not_secret():
    env = os.environ.copy()
    result = subprocess.run(["git", "status"], env=env, capture_output=True, text=True)
    return result.stdout
"""
    findings = _py_findings(code, {"CWE-22", "CWE-918", "CWE-200"})
    by_tool = [(f.tool_name, f.cwe) for f in findings]
    assert by_tool == [
        ("unsafe_dot_regex_for_path", "CWE-22"),
        ("single_ssrf_not_duplicated", "CWE-918"),
    ]


@pytest.mark.skipif(not NODE_OK, reason="Node.js not available")
def test_tsjs_q35_precision_regressions(tmp_path: Path):
    code = """
import { readFile, writeFile } from "./sftp.js";
import crypto from "crypto";

const NWS_API = "https://api.weather.gov";

server.tool("sftp_ops", {}, async ({ sessionId, remotePath }) => {
  const data = await readFile(sessionId, remotePath);
  await writeFile(sessionId, remotePath, data);
  return { content: [{ type: "text", text: "ok" }] };
});

server.tool("hash_cache", {}, async ({ key }) => {
  const h = crypto.createHash("sha256").update(key).digest("hex");
  return fs.readFileSync(`/tmp/cache/${h}.json`, "utf8");
});

server.tool("nws_alerts", {}, async ({ state }) => {
  const url = `${NWS_API}/alerts/active?area=${state}`;
  const res = await fetch(url);
  return { content: [{ type: "text", text: await res.text() }] };
});

server.registerTool(
  "fetch_enum_source",
  {
    description: "Download known source",
    inputSchema: z.object({ source: z.enum(["readme", "changelog"]) }),
  },
  async ({ source }) => {
    const res = await fetch(SOURCE_URLS[source]);
    return { content: [{ type: "text", text: await res.text() }] };
  }
);
"""
    findings = _ts_findings(tmp_path, code, {"CWE-22", "CWE-918"})
    assert findings == []


# ---------------------------------------------------------------------------
# Q3.5.2 Interprocedural Q3 Taint, Guards & Redaction (cross-file)
# ---------------------------------------------------------------------------
def test_python_q3_interprocedural_cross_file(tmp_path: Path):
    repo = tmp_path / "py_interproc"
    repo.mkdir()
    (repo / "guards.py").write_text(
        """
import re
from pathlib import Path
from urllib.parse import urlparse

BASE = Path("/srv/workspace").resolve()
JOB_RE = re.compile(r"^[a-z0-9-]+$")
ALLOWED_HOSTS = {"api.example.com"}

def resolve_safe_path(p: str) -> Path:
    resolved = (BASE / p).resolve()
    if not resolved.is_relative_to(BASE):
        raise ValueError("escape")
    return resolved

def is_valid_job_id(job_id: str) -> bool:
    return bool(JOB_RE.fullmatch(job_id))

def assert_safe_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("blocked host")

def clean_dict(d: dict) -> dict:
    return {k: "[REDACTED]" for k in d}

def weak_denylist_path(p: str) -> tuple[bool, str]:
    import os
    abs_p = os.path.abspath(p)
    if abs_p.startswith("/etc"):
        return False, "restricted"
    return True, "ok"
""",
        encoding="utf-8",
    )
    (repo / "server.py").write_text(
        """
import os, requests
from pathlib import Path
from guards import resolve_safe_path, is_valid_job_id, assert_safe_url, clean_dict, weak_denylist_path

def _write_cfg(path: str):
    Path(path).write_text("ok")

def _mixed_helper(p: str):
    return open(p).read()

@mcp.tool()
def safe_read(p: str):
    safe = resolve_safe_path(p)
    return open(safe).read()

@mcp.tool()
def safe_job(job_id: str):
    if not is_valid_job_id(job_id):
        return None
    return open(f"/tmp/jobs/{job_id}.json").read()

@mcp.tool()
def safe_fetch(url: str):
    assert_safe_url(url)
    return requests.get(url).text

@mcp.tool()
def safe_env():
    return clean_dict(os.environ)

@mcp.tool()
def update_cfg():
    _write_cfg("/var/lib/app/config.json")
    return "done"

@mcp.tool()
def call_mixed_safe(p: str):
    resolve_safe_path(p)
    return _mixed_helper(p)

@mcp.tool()
def call_mixed_unsafe(p: str):
    return _mixed_helper(p)

@mcp.tool()
def read_with_weak_denylist(p: str):
    ok, _ = weak_denylist_path(p)
    if not ok:
        return None
    return open(p).read()
""",
        encoding="utf-8",
    )
    findings, _, _, failed = cli.scan_tree(
        repo, reachable_only=True, no_cache=True,
        cwes={"CWE-22", "CWE-918", "CWE-200"},
    )
    assert failed == 0
    # Only _mixed_helper (called unsafely) and read_with_weak_denylist (denylist, not confinement) must remain flagged!
    assert sorted((f.tool_name, f.cwe) for f in findings) == [
        ("_mixed_helper", "CWE-22"),
        ("read_with_weak_denylist", "CWE-22"),
    ]


@pytest.mark.skipif(not NODE_OK, reason="Node.js not available")
def test_tsjs_q3_interprocedural_cross_file(tmp_path: Path):
    repo = tmp_path / "ts_interproc"
    repo.mkdir()
    (repo / "guards.ts").write_text(
        """
import path from "node:path";

const BASE = "/srv/workspace";
const ID_RE = /^t-[a-z0-9]+-[0-9a-f]{6}$/;

export function validateSafePath(p: string): string {
  const resolved = path.resolve(BASE, p);
  if (!resolved.startsWith(BASE)) {
    throw new Error("escape");
  }
  return resolved;
}

export function isJobId(id: string): boolean {
  return ID_RE.test(id);
}

export function stripSecrets(obj: Record<string, unknown>) {
  return { ...obj, token: "[REDACTED]" };
}
""",
        encoding="utf-8",
    )
    (repo / "server.ts").write_text(
        """
import fs from "node:fs";
import { validateSafePath, isJobId, stripSecrets } from "./guards.js";

const API_BASE = "https://api.weather.gov";

async function makeApiRequest(url: string) {
  const res = await fetch(url);
  return res.text();
}

server.tool("safe_read", {}, async ({ p }) => {
  const safe = validateSafePath(p);
  return { content: [{ type: "text", text: fs.readFileSync(safe, "utf8") }] };
});

server.tool("safe_job", {}, async ({ id }) => {
  if (!isJobId(id)) return { content: [{ type: "text", text: "invalid" }] };
  return { content: [{ type: "text", text: fs.readFileSync(`/tmp/${id}.json`, "utf8") }] };
});

server.tool("safe_env", {}, async () => {
  return { content: [{ type: "text", text: JSON.stringify(stripSecrets(process.env)) }] };
});

server.tool("safe_weather", {}, async ({ state }) => {
  const url = `${API_BASE}/alerts/active?area=${state}`;
  return { content: [{ type: "text", text: await makeApiRequest(url) }] };
});

server.tool("unsafe_read", {}, async ({ p }) => {
  return { content: [{ type: "text", text: fs.readFileSync(p, "utf8") }] };
});
""",
        encoding="utf-8",
    )
    findings, _, _, failed = cli.scan_tree(
        repo, reachable_only=True, no_cache=True,
        cwes={"CWE-22", "CWE-918", "CWE-200"},
    )
    assert failed == 0
    assert [(f.tool_name, f.cwe) for f in findings] == [("unsafe_read", "CWE-22")]


# ---------------------------------------------------------------------------
# Q3.5.3 Web UI & GitHub Action Multi-CWE Integration
# ---------------------------------------------------------------------------
def test_web_payloads_multi_cwe_and_action_yml(tmp_path: Path):
    from argvguard.web import server as web_server

    # 1. _parse_cwe_param
    assert web_server._parse_cwe_param(None) is None
    assert web_server._parse_cwe_param([]) is None
    assert web_server._parse_cwe_param("78,22") == {"CWE-78", "CWE-22"}
    assert web_server._parse_cwe_param(["CWE-918"]) == {"CWE-918"}
    with pytest.raises(ValueError):
        web_server._parse_cwe_param(["CWE-999"])

    # 2. _scan_payload with cwes & reachable_only
    before = tmp_path / "before"
    after = tmp_path / "after"
    before.mkdir()
    after.mkdir()
    (before / "srv.py").write_text(
        """
import os, subprocess, requests

@mcp.tool()
def risky(cmd: str, path: str, url: str):
    subprocess.run(f"echo {cmd}", shell=True)
    open(path).read()
    requests.get(url)
    return dict(os.environ)

def dead_helper(url: str):
    requests.get(url)
""",
        encoding="utf-8",
    )
    (after / "srv.py").write_text(
        """
import os, shlex, subprocess, requests

@mcp.tool()
def risky(cmd: str, path: str, url: str):
    subprocess.run(f"echo {shlex.quote(cmd)}", shell=True)
    open(path).read()
    requests.get(url)
    return {"ok": True}
""",
        encoding="utf-8",
    )

    rep_all = web_server._scan_payload(str(before), reachable_only=True)
    assert rep_all["cwe_counts"] == {"CWE-200": 1, "CWE-22": 1, "CWE-78": 1, "CWE-918": 1}
    assert rep_all["reachable_only"] is True
    assert "CWE-918" in rep_all["supported_cwes"]

    rep_ssrf = web_server._scan_payload(str(before), cwes={"CWE-918"}, reachable_only=True)
    assert rep_ssrf["cwe_counts"] == {"CWE-918": 1}
    assert len(rep_ssrf["findings"]) == 1
    assert rep_ssrf["findings"][0]["cwe"] == "CWE-918"

    # 3. _verify_payload with cwes filter & CWE tags on remaining items
    vf = web_server._verify_payload(str(before), str(after), cwes={"CWE-78", "CWE-22"}, reachable_only=True)
    assert len(vf["fixed"]) == 1
    assert len(vf["remaining"]) == 1
    assert vf["remaining"][0]["cwe"] == "CWE-22"

    # 4. action.yml wires `cwe` input to `--cwe`
    root = Path(__file__).resolve().parent.parent
    action_text = (root / "action.yml").read_text(encoding="utf-8")
    assert "cwe:" in action_text
    assert "INPUT_CWE:" in action_text
    assert '--cwe "$INPUT_CWE"' in action_text

    # 5. index.html contains multi-CWE controls & taint styling
    html_text = (root / "argvguard" / "web" / "index.html").read_text(encoding="utf-8")
    assert 'id="scan-cwes"' in html_text
    assert 'id="vf-cwes"' in html_text
    assert 'id="scan-reachable"' in html_text
    assert 'id="threat-classes"' in html_text


def test_python_normalized_allowlist_and_compound_if_guards(tmp_path: Path):
    """v1.1 regression: allowlist/guards on normalized derived variables and compound `or` early-returns."""
    srv = tmp_path / "enablement_srv.py"
    srv.write_text(
        """
import subprocess
from pathlib import Path

VALID_PLATFORMS = frozenset({'ec2', 'ecs', 'lambda', 'eks'})
VALID_LANGUAGES = frozenset({'python', 'nodejs', 'java', 'dotnet'})
FORBIDDEN = frozenset({'/etc/passwd', '/etc/shadow'})

@mcp.tool()
def get_enablement_guide(service_platform: str, service_language: str) -> str:
    platform_str = service_platform.lower().strip()
    language_str = service_language.lower().strip()
    if platform_str not in VALID_PLATFORMS or language_str not in VALID_LANGUAGES:
        return "unsupported"
    guides_dir = Path(__file__).parent / 'templates'
    template_file = guides_dir / platform_str / f'{platform_str}-{language_str}.md'
    with open(template_file, 'r') as f:
        return f.read()

@mcp.tool()
def denylist_not_allowlist(path: str) -> str:
    p_norm = path.lower().strip()
    if p_norm in FORBIDDEN:
        return "blocked"
    with open(p_norm, 'r') as f:
        return f.read()

@mcp.tool()
def safe_git_norm_allowlist(platform: str) -> str:
    p_norm = platform.lower().strip()
    if p_norm not in VALID_PLATFORMS:
        raise ValueError("invalid")
    return subprocess.run(["git", "log", p_norm], capture_output=True, text=True).stdout

@mcp.tool()
def unsafe_git_strip_dash(ref: str) -> str:
    # strip('-') can hide a leading dash on raw `ref`, so it must NOT be credited
    cleaned = ref.strip("-")
    if cleaned not in VALID_PLATFORMS:
        raise ValueError("invalid")
    return subprocess.run(["git", "log", ref], capture_output=True, text=True).stdout
""",
        encoding="utf-8",
    )
    findings, _, _, failed = cli.scan_tree(srv, reachable_only=True, no_cache=True)
    assert failed == 0
    flagged = sorted((f.tool_name, f.cwe) for f in findings)
    assert ("get_enablement_guide", "CWE-22") not in flagged
    assert ("safe_git_norm_allowlist", "CWE-88") not in flagged
    assert ("denylist_not_allowlist", "CWE-22") in flagged
    assert ("unsafe_git_strip_dash", "CWE-88") in flagged
