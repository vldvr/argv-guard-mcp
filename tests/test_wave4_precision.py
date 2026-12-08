"""Regression tests for Wave 4 field-hardening precision & performance fixes."""
from __future__ import annotations

from pathlib import Path

from argvguard import cli


def _scan_snippet(tmp_path: Path, filename: str, code: str):
    p = tmp_path / filename
    p.write_text(code, encoding="utf-8")
    findings, _cands, analyzed, failed = cli.scan_tree(
        tmp_path,
        warn=lambda _m: None,
        include_tests=False,
        reachable_only=True,
        no_cache=True,
        check_prompts=True,
    )
    assert analyzed >= 1 and failed == 0
    return findings


def test_env_opt_in_dns_rebinding_disable_not_flagged(tmp_path: Path):
    code = '''
import os
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

mcp = FastMCP("demo")

def run(host: str):
    if host == "0.0.0.0" and os.environ.get("DEMO_DISABLE_REBIND") == "1":
        mcp.settings.transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=False
        )
    else:
        mcp.settings.transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=["127.0.0.1:*"],
        )
    mcp.run(transport="streamable-http")
'''
    findings = _scan_snippet(tmp_path, "server.py", code)
    cwe346 = [f for f in findings if f.cwe == "CWE-346"]
    assert not cwe346, f"Expected opt-in env-guarded DNS disable to pass, got: {cwe346}"


def test_unconditional_dns_rebinding_disable_still_flagged(tmp_path: Path):
    code = '''
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

mcp = FastMCP("demo")
mcp.settings.transport_security = TransportSecuritySettings(
    enable_dns_rebinding_protection=False
)
mcp.run(transport="streamable-http")
'''
    findings = _scan_snippet(tmp_path, "server.py", code)
    assert any(f.cwe == "CWE-346" for f in findings)


def test_class_dict_validator_path_confinement_clears_cwe22(tmp_path: Path):
    code = '''
import os
from mcp.server.fastmcp import FastMCP

WORKSPACE_DIR = "/tmp/workspace"
mcp = FastMCP("demo")

class ValidationUtils:
    @staticmethod
    def validate_workspace_path(path: str, workspace_dir: str) -> dict:
        real_path = os.path.realpath(path)
        real_workspace = os.path.realpath(workspace_dir)
        if not (real_path == real_workspace or real_path.startswith(real_workspace + os.sep)):
            return {"valid": False, "error": "outside workspace"}
        return {"valid": True}

@mcp.tool()
def read_manifest(project_dir: str) -> str:
    check = ValidationUtils.validate_workspace_path(project_dir, WORKSPACE_DIR)
    if not check["valid"]:
        return check["error"]
    with open(os.path.join(project_dir, "AndroidManifest.xml"), "r", encoding="utf-8") as fh:
        return fh.read()
'''
    findings = _scan_snippet(tmp_path, "server.py", code)
    cwe22 = [f for f in findings if f.cwe == "CWE-22"]
    assert not cwe22, f"Expected class workspace validator to clear CWE-22, got: {cwe22}"


def test_ts_create_origin_check_clears_cwe346(tmp_path: Path):
    code = '''
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";

export function register(fastify: any, deps: any) {
  fastify.get("/sse", { onRequest: createOriginCheck(deps.originPolicy) }, async (_req: any, reply: any) => {
    const transport = new SSEServerTransport("/messages", reply.raw);
    return transport;
  });
}
'''
    findings = _scan_snippet(tmp_path, "mcpService.ts", code)
    cwe346 = [f for f in findings if f.cwe == "CWE-346"]
    assert not cwe346, f"Expected createOriginCheck(deps.originPolicy) to clear CWE-346, got: {cwe346}"
