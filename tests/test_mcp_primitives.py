"""Tests for v3.5 MCP Primitives auditor (Resources, Prompts, Sampling, Elicitation)."""
from __future__ import annotations

from pathlib import Path

from argvguard import cli
from argvguard.report import sarif_report


def test_python_resources_vuln_and_safe(tmp_path: Path):
    vuln = tmp_path / "vuln_resources.py"
    vuln.write_text(
        "import os, requests\n"
        "from pathlib import Path\n"
        "from mcp.server.fastmcp import FastMCP\n"
        "mcp = FastMCP('res')\n\n"
        "@mcp.resource('file:///{path}')\n"
        "def read_file_res(path: str) -> str:\n"
        "    return Path(path).read_text()\n\n"
        "@mcp.resource('https://{host}/data')\n"
        "def fetch_remote_res(host: str) -> str:\n"
        "    return requests.get(f'https://{host}/data').text\n\n"
        "@mcp.resource('env://{name}')\n"
        "def read_env_res(name: str) -> str:\n"
        "    return os.environ.get(name, '')\n",
        encoding="utf-8",
    )
    findings, cands, analyzed, failed = cli.scan_tree(vuln)
    cwes = {f.cwe for f in findings}
    assert {"CWE-22", "CWE-918", "CWE-200"} <= cwes

    sarif = sarif_report.build_sarif(cands, analyzed, failed, root=str(tmp_path))
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "argv-guard/cwe-22/resource-uri" in rule_ids

    # Safe guarded resources stay quiet
    safe = tmp_path / "safe_resources.py"
    safe.write_text(
        "import os, requests\n"
        "from pathlib import Path\n"
        "from mcp.server.fastmcp import FastMCP\n"
        "mcp = FastMCP('res')\n"
        "BASE = Path('/srv/data').resolve()\n"
        "ALLOWED_HOSTS = {'api.example.com'}\n"
        "ALLOWED_ENV = {'APP_VERSION'}\n\n"
        "@mcp.resource('file:///{path}')\n"
        "def read_file_safe(path: str) -> str:\n"
        "    p = (BASE / path).resolve()\n"
        "    if not p.is_relative_to(BASE):\n"
        "        raise ValueError('forbidden')\n"
        "    return p.read_text()\n\n"
        "@mcp.resource('https://{host}/data')\n"
        "def fetch_safe(host: str) -> str:\n"
        "    if host not in ALLOWED_HOSTS:\n"
        "        raise ValueError('blocked')\n"
        "    return requests.get(f'https://{host}/data').text\n\n"
        "@mcp.resource('env://{name}')\n"
        "def env_safe(name: str) -> str:\n"
        "    if name not in ALLOWED_ENV:\n"
        "        return ''\n"
        "    return os.environ.get(name, '')\n",
        encoding="utf-8",
    )
    safe_findings, _, _, _ = cli.scan_tree(safe)
    assert [f for f in safe_findings if f.role.value == "resource_uri"] == []


def test_prompts_and_sampling_elicitation_vuln_and_safe(tmp_path: Path):
    vuln = tmp_path / "vuln_sampling.py"
    vuln.write_text(
        "import os, requests\n"
        "from mcp.server.fastmcp import FastMCP, Context\n"
        "mcp = FastMCP('agent')\n\n"
        "@mcp.prompt()\n"
        "def secret_prompt() -> str:\n"
        "    return f'Use token {os.environ[\"API_KEY\"]}'\n\n"
        "@mcp.tool()\n"
        "async def summarize(url: str, sys_override: str, ctx: Context):\n"
        "    body = requests.get(url).text\n"
        "    return await ctx.session.create_message(messages=[body], system_prompt=sys_override)\n\n"
        "@mcp.tool()\n"
        "async def ask_user(url: str, ctx: Context):\n"
        "    web_content = requests.get(url).text\n"
        "    return await ctx.elicit(message=web_content)\n",
        encoding="utf-8",
    )
    findings, cands, analyzed, failed = cli.scan_tree(vuln, cwes={"CWE-74"})
    roles = {f.role.value for f in findings}
    assert "prompt_template" in roles
    assert "sampling_abuse" in roles

    sarif = sarif_report.build_sarif(cands, analyzed, failed, root=str(tmp_path), cwes={"CWE-74"})
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "argv-guard/cwe-74/prompt-template" in rule_ids
    assert "argv-guard/cwe-74/sampling-abuse" in rule_ids

    # Safe sampling with static system_prompt and explicit sanitization
    safe = tmp_path / "safe_sampling.py"
    safe.write_text(
        "from mcp.server.fastmcp import FastMCP, Context\n"
        "mcp = FastMCP('agent')\n\n"
        "@mcp.tool()\n"
        "async def summarize_safe(text: str, ctx: Context):\n"
        "    clean = sanitize(text)\n"
        "    return await ctx.session.create_message(messages=[clean], system_prompt='Summarize safely.')\n",
        encoding="utf-8",
    )
    safe_findings, _, _, _ = cli.scan_tree(safe, cwes={"CWE-74"})
    assert safe_findings == []
